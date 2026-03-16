import os
import io
import secrets
import tempfile
from datetime import datetime, timezone, timedelta

from flask import Blueprint, request, jsonify, send_file, current_app
from flask_jwt_extended import get_jwt_identity
from werkzeug.utils import secure_filename

from models import db, File, Folder, SharedFile, User, Notification
from utils import (
    FileEncryption, compute_checksum, get_mime_type,
    secure_filename_custom, allowed_file, log_activity, jwt_required_custom
)

file_bp = Blueprint('files', __name__, url_prefix='/api/files')


def create_notification(user_id, type_, title, message, data=None):
    notif = Notification(user_id=user_id, type=type_, title=title, message=message, data=data)
    db.session.add(notif)


# ──────────────────────────────────────────────────────────────
# LIST FILES
# ──────────────────────────────────────────────────────────────
@file_bp.route('', methods=['GET'])
@jwt_required_custom
def list_files():
    user_id   = get_jwt_identity()
    folder_id = request.args.get('folder_id')
    search    = request.args.get('search', '').strip()
    file_type = request.args.get('type', '')
    starred   = request.args.get('starred') == 'true'
    page      = int(request.args.get('page', 1))
    per_page  = min(int(request.args.get('per_page', 50)), 100)

    print(f"[DEBUG] Loading files for user: {user_id}")

    query = File.query.filter_by(owner_id=user_id, is_deleted=False)

    if folder_id:
        query = query.filter_by(folder_id=folder_id)
    else:
        if not search and not starred:
            query = query.filter_by(folder_id=None)

    if search:
        query = query.filter(File.original_name.ilike(f'%{search}%'))

    if starred:
        query = query.filter_by(is_starred=True)

    if file_type:
        ext_map = {
            'documents': ['pdf', 'doc', 'docx', 'xls', 'xlsx', 'ppt', 'pptx', 'txt'],
            'images':    ['jpg', 'jpeg', 'png', 'gif', 'webp', 'svg', 'bmp'],
            'videos':    ['mp4', 'avi', 'mov', 'mkv', 'webm'],
            'audio':     ['mp3', 'wav', 'ogg', 'flac'],
            'archives':  ['zip', 'rar', '7z', 'tar', 'gz'],
        }
        if file_type in ext_map:
            query = query.filter(File.file_extension.in_(ext_map[file_type]))

    total = query.count()
    print(f"[DEBUG] Total files found: {total}")

    files = query.order_by(File.updated_at.desc()).paginate(
        page=page, per_page=per_page, error_out=False
    )

    return jsonify({
        'files': [f.to_dict() for f in files.items],
        'total': total,
        'page':  page,
        'pages': files.pages,
    })


# ──────────────────────────────────────────────────────────────
# UPLOAD FILE
# ──────────────────────────────────────────────────────────────
@file_bp.route('/upload', methods=['POST'])
@jwt_required_custom
def upload_file():
    user_id = get_jwt_identity()
    user    = User.query.get(user_id)

    if 'file' not in request.files:
        return jsonify({'error': 'No file provided'}), 400

    files         = request.files.getlist('file')
    folder_id     = request.form.get('folder_id')
    tags_raw      = request.form.get('tags', '')
    tags          = [t.strip() for t in tags_raw.split(',') if t.strip()] if tags_raw else None

    upload_folder = current_app.config['UPLOAD_FOLDER']
    os.makedirs(upload_folder, exist_ok=True)

    results    = []
    total_size = 0

    for upload in files:
        if not upload or not upload.filename:
            continue

        if not allowed_file(upload.filename):
            results.append({'name': upload.filename, 'error': 'File type not allowed'})
            continue

        file_data = upload.read()
        file_size = len(file_data)
        total_size += file_size

        max_size = current_app.config['MAX_CONTENT_LENGTH']
        if file_size > max_size:
            results.append({
                'name': upload.filename,
                'error': f'File too large (max {max_size // 1024 // 1024}MB)'
            })
            continue

        if (user.storage_used or 0) + total_size > (user.storage_quota or 10737418240):
            results.append({'name': upload.filename, 'error': 'Storage quota exceeded'})
            continue

        file_ext    = upload.filename.rsplit('.', 1)[-1].lower() if '.' in upload.filename else ''
        stored_name = secure_filename_custom(upload.filename)

        tmp = tempfile.NamedTemporaryFile(delete=False)
        try:
            tmp.write(file_data)
            tmp.close()

            checksum       = compute_checksum(tmp.name)
            encrypted_path = os.path.join(upload_folder, stored_name)
            key_hex, iv_hex = FileEncryption.encrypt_file(tmp.name, encrypted_path)
            mime           = get_mime_type(upload.filename)

            file_record = File(
                owner_id       = user_id,
                folder_id      = folder_id or None,
                original_name  = secure_filename(upload.filename),
                stored_name    = stored_name,
                file_path      = encrypted_path,
                mime_type      = mime,
                file_size      = file_size,
                file_extension = file_ext,
                encryption_key = key_hex,
                iv             = iv_hex,
                checksum       = checksum,
                is_encrypted   = True,
                
            )
            db.session.add(file_record)
            user.storage_used = (user.storage_used or 0) + file_size

            results.append({
                'name':    upload.filename,
                'id':      file_record.id,
                'success': True,
                'size':    file_size,
            })
            log_activity('file_upload', 'file', file_record.id, upload.filename,
                         user_id=user_id, details={'size': file_size, 'mime': mime})

        except Exception as e:
            print(f"[Upload Error] {upload.filename}: {e}")
            results.append({'name': upload.filename, 'error': str(e)})
        finally:
            try:
                os.unlink(tmp.name)
            except Exception:
                pass

    db.session.commit()
    print(f"[DEBUG] Upload complete. Results: {results}")
    return jsonify({'results': results}), 201


# ──────────────────────────────────────────────────────────────
# DOWNLOAD FILE
# ──────────────────────────────────────────────────────────────
@file_bp.route('/<file_id>/download', methods=['GET'])
@jwt_required_custom
def download_file(file_id):
    user_id = get_jwt_identity()
    file    = File.query.get_or_404(file_id)

    if file.owner_id != user_id:
        share = SharedFile.query.filter_by(
            file_id=file_id, shared_with=user_id
        ).filter(SharedFile.permission.in_(['download', 'edit', 'owner'])).first()
        if not share or not share.is_valid():
            return jsonify({'error': 'Access denied'}), 403

    if file.is_deleted:
        return jsonify({'error': 'File has been deleted'}), 404

    try:
        decrypted_bytes = FileEncryption.decrypt_to_bytes(
            file.file_path, file.encryption_key, file.iv
        )
        file.download_count = (file.download_count or 0) + 1
        db.session.commit()

        log_activity('file_download', 'file', file.id, file.original_name, user_id=user_id)

        return send_file(
            io.BytesIO(decrypted_bytes),
            download_name=file.original_name,
            mimetype=file.mime_type or 'application/octet-stream',
            as_attachment=True
        )
    except Exception as e:
        return jsonify({'error': f'Download failed: {str(e)}'}), 500


# ──────────────────────────────────────────────────────────────
# GET FILE METADATA
# ──────────────────────────────────────────────────────────────
@file_bp.route('/<file_id>', methods=['GET'])
@jwt_required_custom
def get_file(file_id):
    user_id = get_jwt_identity()
    file    = File.query.get_or_404(file_id)

    if file.owner_id != user_id:
        share = SharedFile.query.filter_by(file_id=file_id, shared_with=user_id).first()
        if not share or not share.is_valid():
            return jsonify({'error': 'Access denied'}), 403

    return jsonify({'file': file.to_dict()})


# ──────────────────────────────────────────────────────────────
# UPDATE FILE
# ──────────────────────────────────────────────────────────────
@file_bp.route('/<file_id>', methods=['PUT'])
@jwt_required_custom
def update_file(file_id):
    user_id = get_jwt_identity()
    file    = File.query.get_or_404(file_id)

    if file.owner_id != user_id:
        return jsonify({'error': 'Access denied'}), 403

    data = request.get_json()
    if 'name' in data:
        file.original_name = data['name'].strip()
    if 'folder_id' in data:
        file.folder_id = data['folder_id'] or None
    if 'is_starred' in data:
        file.is_starred = bool(data['is_starred'])
    if 'tags' in data:
        file.tags = [t.strip() for t in data['tags'] if t.strip()] if data['tags'] else None

    db.session.commit()
    log_activity('file_update', 'file', file.id, file.original_name, user_id=user_id)
    return jsonify({'file': file.to_dict()})


# ──────────────────────────────────────────────────────────────
# DELETE FILE
# ──────────────────────────────────────────────────────────────
@file_bp.route('/<file_id>', methods=['DELETE'])
@jwt_required_custom
def delete_file(file_id):
    user_id = get_jwt_identity()
    file    = File.query.get_or_404(file_id)

    if file.owner_id != user_id:
        return jsonify({'error': 'Access denied'}), 403

    permanent = request.args.get('permanent') == 'true'

    if permanent:
        try:
            os.remove(file.file_path)
        except Exception:
            pass
        user = User.query.get(user_id)
        user.storage_used = max(0, (user.storage_used or 0) - file.file_size)
        db.session.delete(file)
        log_activity('file_delete_permanent', 'file', file.id, file.original_name, user_id=user_id)
    else:
        file.is_deleted = True
        file.deleted_at = datetime.now(timezone.utc)
        log_activity('file_delete', 'file', file.id, file.original_name, user_id=user_id)

    db.session.commit()
    return jsonify({'message': 'File deleted'})


# ──────────────────────────────────────────────────────────────
# SHARE FILE
# ──────────────────────────────────────────────────────────────
@file_bp.route('/<file_id>/share', methods=['POST'])
@jwt_required_custom
def share_file(file_id):
    user_id = get_jwt_identity()
    file    = File.query.get_or_404(file_id)

    if file.owner_id != user_id:
        return jsonify({'error': 'Access denied'}), 403

    data          = request.get_json()
    share_type    = data.get('type', 'link')
    permission    = data.get('permission', 'view')
    expires_hours = data.get('expires_hours')
    password      = data.get('password')
    is_one_time   = data.get('is_one_time', False)
    max_downloads = data.get('max_downloads')
    target_email  = data.get('email')

    expires_at = None
    if expires_hours:
        expires_at = datetime.now(timezone.utc) + timedelta(hours=int(expires_hours))

    share = SharedFile(
        file_id       = file_id,
        shared_by     = user_id,
        permission    = permission,
        is_one_time   = is_one_time,
        max_downloads = max_downloads,
        expires_at    = expires_at,
    )

    if password:
        from flask_bcrypt import Bcrypt
        bc = Bcrypt()
        share.share_password_hash = bc.generate_password_hash(password).decode('utf-8')

    if share_type == 'link':
        share.share_token = secrets.token_urlsafe(32)
        share.is_public   = True
    elif share_type == 'user' and target_email:
        target_user = User.query.filter_by(email=target_email).first()
        if not target_user:
            return jsonify({'error': 'User not found'}), 404
        share.shared_with = target_user.id
        sharer = User.query.get(user_id)
        create_notification(
            target_user.id, 'file_shared', 'File Shared With You',
            f'{sharer.username} shared "{file.original_name}" with you',
            data={'file_id': file_id, 'shared_by': user_id}
        )

    db.session.add(share)
    db.session.commit()

    share_link = None
    if share.share_token:
        app_url    = current_app.config.get('APP_URL', 'http://127.0.0.1:5000')
        share_link = f"{app_url}/s/{share.share_token}"

    log_activity('file_share', 'file', file.id, file.original_name, user_id=user_id,
                 details={'type': share_type, 'permission': permission})

    return jsonify({'share': share.to_dict(), 'share_link': share_link}), 201


# ──────────────────────────────────────────────────────────────
# PUBLIC SHARE ACCESS
# ──────────────────────────────────────────────────────────────
@file_bp.route('/shared/<token>', methods=['GET', 'POST'])
def access_shared_file(token):
    share = SharedFile.query.filter_by(share_token=token).first()
    if not share or not share.is_valid():
        return jsonify({'error': 'Share link is invalid or expired'}), 404

    file = File.query.get(share.file_id)
    if not file or file.is_deleted:
        return jsonify({'error': 'File not found'}), 404

    if share.share_password_hash:
        if request.method == 'GET':
            return jsonify({'requires_password': True, 'file_name': file.original_name})
        password = request.get_json(force=True).get('password', '')
        if not share.check_password(password):
            return jsonify({'error': 'Wrong password'}), 401

    if share.permission == 'view':
        return jsonify({'file': file.to_dict(), 'permission': share.permission,
                        'expires_at': share.expires_at.isoformat() if share.expires_at else None})

    try:
        decrypted_bytes = FileEncryption.decrypt_to_bytes(file.file_path, file.encryption_key, file.iv)
        share.download_count = (share.download_count or 0) + 1
        share.accessed_at    = datetime.now(timezone.utc)
        if share.is_one_time:
            share.revoked_at = datetime.now(timezone.utc)
        file.download_count  = (file.download_count or 0) + 1
        db.session.commit()
        log_activity('shared_download', 'file', file.id, file.original_name, details={'token': token[:8]})
        return send_file(io.BytesIO(decrypted_bytes), download_name=file.original_name,
                         mimetype=file.mime_type or 'application/octet-stream', as_attachment=True)
    except Exception as e:
        return jsonify({'error': str(e)}), 500


# ──────────────────────────────────────────────────────────────
# LIST SHARES FOR FILE
# ──────────────────────────────────────────────────────────────
@file_bp.route('/<file_id>/shares', methods=['GET'])
@jwt_required_custom
def list_file_shares(file_id):
    user_id = get_jwt_identity()
    file    = File.query.get_or_404(file_id)
    if file.owner_id != user_id:
        return jsonify({'error': 'Access denied'}), 403
    shares = SharedFile.query.filter_by(file_id=file_id).all()
    return jsonify({'shares': [s.to_dict() for s in shares]})


# ──────────────────────────────────────────────────────────────
# REVOKE SHARE
# ──────────────────────────────────────────────────────────────
@file_bp.route('/shares/<share_id>/revoke', methods=['POST'])
@jwt_required_custom
def revoke_share(share_id):
    user_id = get_jwt_identity()
    share   = SharedFile.query.get_or_404(share_id)
    if share.shared_by != user_id:
        return jsonify({'error': 'Access denied'}), 403
    share.revoked_at = datetime.now(timezone.utc)
    db.session.commit()
    return jsonify({'message': 'Share revoked'})


# ──────────────────────────────────────────────────────────────
# FILES SHARED WITH ME
# ──────────────────────────────────────────────────────────────
@file_bp.route('/shared-with-me', methods=['GET'])
@jwt_required_custom
def shared_with_me():
    user_id = get_jwt_identity()
    shares  = SharedFile.query.filter_by(shared_with=user_id).filter(SharedFile.revoked_at.is_(None)).all()
    result  = []
    for share in shares:
        if not share.is_valid():
            continue
        f = File.query.get(share.file_id)
        if f and not f.is_deleted:
            fd = f.to_dict()
            fd['permission'] = share.permission
            fd['shared_by']  = share.shared_by
            result.append(fd)
    return jsonify({'files': result})