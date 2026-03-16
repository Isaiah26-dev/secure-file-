from flask import Blueprint, request, jsonify
from flask_jwt_extended import get_jwt_identity

from models import db, Folder, File, User, ActivityLog, Notification
from utils import log_activity, jwt_required_custom, admin_required, sanitize_input

# ──────────────────────────────────────────────────────────────
# FOLDER ROUTES
# ──────────────────────────────────────────────────────────────
folder_bp = Blueprint('folders', __name__, url_prefix='/api/folders')


@folder_bp.route('', methods=['GET'])
@jwt_required_custom
def list_folders():
    user_id = get_jwt_identity()
    parent_id = request.args.get('parent_id')

    query = Folder.query.filter_by(owner_id=user_id)
    if parent_id:
        query = query.filter_by(parent_id=parent_id)
    else:
        query = query.filter_by(parent_id=None)

    folders = query.order_by(Folder.name).all()
    return jsonify({'folders': [f.to_dict() for f in folders]})


@folder_bp.route('', methods=['POST'])
@jwt_required_custom
def create_folder():
    user_id = get_jwt_identity()
    data = request.get_json()

    name = sanitize_input(data.get('name', '').strip())
    if not name:
        return jsonify({'error': 'Folder name is required'}), 400

    parent_id = data.get('parent_id')
    color = data.get('color', '#6366f1')

    folder = Folder(
        owner_id=user_id,
        name=name,
        parent_id=parent_id,
        color=color,
    )
    db.session.add(folder)
    db.session.commit()

    log_activity('folder_create', 'folder', folder.id, folder.name, user_id=user_id)
    return jsonify({'folder': folder.to_dict()}), 201


@folder_bp.route('/<folder_id>', methods=['PUT'])
@jwt_required_custom
def update_folder(folder_id):
    user_id = get_jwt_identity()
    folder = Folder.query.get_or_404(folder_id)

    if folder.owner_id != user_id:
        return jsonify({'error': 'Access denied'}), 403

    data = request.get_json()
    if 'name' in data:
        folder.name = sanitize_input(data['name'].strip())
    if 'color' in data:
        folder.color = data['color']
    if 'is_starred' in data:
        folder.is_starred = bool(data['is_starred'])

    db.session.commit()
    return jsonify({'folder': folder.to_dict()})


@folder_bp.route('/<folder_id>', methods=['DELETE'])
@jwt_required_custom
def delete_folder(folder_id):
    user_id = get_jwt_identity()
    folder = Folder.query.get_or_404(folder_id)

    if folder.owner_id != user_id:
        return jsonify({'error': 'Access denied'}), 403

    # Soft-delete all files in folder
    File.query.filter_by(folder_id=folder_id, owner_id=user_id).update({'is_deleted': True})
    db.session.delete(folder)
    db.session.commit()

    log_activity('folder_delete', 'folder', folder.id, folder.name, user_id=user_id)
    return jsonify({'message': 'Folder deleted'})


# ──────────────────────────────────────────────────────────────
# ADMIN ROUTES
# ──────────────────────────────────────────────────────────────
admin_bp = Blueprint('admin', __name__, url_prefix='/api/admin')


@admin_bp.route('/users', methods=['GET'])
@admin_required
def list_users():
    page = int(request.args.get('page', 1))
    per_page = min(int(request.args.get('per_page', 20)), 100)
    search = request.args.get('search', '').strip()

    query = User.query
    if search:
        query = query.filter(
            db.or_(User.email.ilike(f'%{search}%'), User.username.ilike(f'%{search}%'))
        )

    total = query.count()
    users = query.order_by(User.created_at.desc()).paginate(page=page, per_page=per_page, error_out=False)

    return jsonify({
        'users': [u.to_dict(include_private=True) for u in users.items],
        'total': total,
        'page': page,
        'pages': users.pages,
    })


@admin_bp.route('/users/<user_id>/suspend', methods=['POST'])
@admin_required
def suspend_user(user_id):
    admin_id = get_jwt_identity()
    user = User.query.get_or_404(user_id)

    if user.is_admin:
        return jsonify({'error': 'Cannot suspend admin'}), 403

    user.is_suspended = True
    db.session.commit()
    log_activity('user_suspend', 'user', user.id, user.email, user_id=admin_id)
    return jsonify({'message': f'User {user.username} suspended'})


@admin_bp.route('/users/<user_id>/unsuspend', methods=['POST'])
@admin_required
def unsuspend_user(user_id):
    admin_id = get_jwt_identity()
    user = User.query.get_or_404(user_id)
    user.is_suspended = False
    db.session.commit()
    log_activity('user_unsuspend', 'user', user.id, user.email, user_id=admin_id)
    return jsonify({'message': f'User {user.username} unsuspended'})


@admin_bp.route('/users/<user_id>', methods=['DELETE'])
@admin_required
def delete_user(user_id):
    admin_id = get_jwt_identity()
    user = User.query.get_or_404(user_id)

    if user.is_admin:
        return jsonify({'error': 'Cannot delete admin'}), 403

    log_activity('user_delete', 'user', user.id, user.email, user_id=admin_id)
    db.session.delete(user)
    db.session.commit()
    return jsonify({'message': 'User deleted'})


@admin_bp.route('/stats', methods=['GET'])
@admin_required
def system_stats():
    total_users = User.query.count()
    active_users = User.query.filter_by(is_suspended=False).count()
    total_files = File.query.filter_by(is_deleted=False).count()
    total_storage = db.session.query(db.func.sum(User.storage_used)).scalar() or 0

    recent_activity = ActivityLog.query.order_by(
        ActivityLog.created_at.desc()
    ).limit(50).all()

    return jsonify({
        'stats': {
            'total_users': total_users,
            'active_users': active_users,
            'total_files': total_files,
            'total_storage': total_storage,
        },
        'recent_activity': [a.to_dict() for a in recent_activity]
    })


@admin_bp.route('/logs', methods=['GET'])
@admin_required
def get_logs():
    page = int(request.args.get('page', 1))
    per_page = min(int(request.args.get('per_page', 50)), 200)
    action = request.args.get('action')
    user_id_filter = request.args.get('user_id')

    query = ActivityLog.query
    if action:
        query = query.filter_by(action=action)
    if user_id_filter:
        query = query.filter_by(user_id=user_id_filter)

    total = query.count()
    logs = query.order_by(ActivityLog.created_at.desc()).paginate(page=page, per_page=per_page, error_out=False)

    return jsonify({
        'logs': [l.to_dict() for l in logs.items],
        'total': total,
        'page': page,
        'pages': logs.pages,
    })


# ──────────────────────────────────────────────────────────────
# NOTIFICATION ROUTES
# ──────────────────────────────────────────────────────────────
notif_bp = Blueprint('notifications', __name__, url_prefix='/api/notifications')


@notif_bp.route('', methods=['GET'])
@jwt_required_custom
def get_notifications():
    user_id = get_jwt_identity()
    notifications = Notification.query.filter_by(user_id=user_id).order_by(
        Notification.created_at.desc()
    ).limit(50).all()

    unread = Notification.query.filter_by(user_id=user_id, is_read=False).count()

    return jsonify({
        'notifications': [n.to_dict() for n in notifications],
        'unread_count': unread,
    })


@notif_bp.route('/mark-read', methods=['POST'])
@jwt_required_custom
def mark_read():
    user_id = get_jwt_identity()
    data = request.get_json()
    notif_ids = data.get('ids', [])

    if notif_ids:
        Notification.query.filter(
            Notification.id.in_(notif_ids),
            Notification.user_id == user_id
        ).update({'is_read': True}, synchronize_session=False)
    else:
        Notification.query.filter_by(user_id=user_id, is_read=False).update({'is_read': True})

    db.session.commit()
    return jsonify({'message': 'Marked as read'})


# ──────────────────────────────────────────────────────────────
# DASHBOARD ROUTE
# ──────────────────────────────────────────────────────────────
dashboard_bp = Blueprint('dashboard', __name__, url_prefix='/api/dashboard')


@dashboard_bp.route('', methods=['GET'])
@jwt_required_custom
def get_dashboard():
    user_id = get_jwt_identity()
    user = User.query.get(user_id)

    recent_files = File.query.filter_by(owner_id=user_id, is_deleted=False).order_by(
        File.updated_at.desc()
    ).limit(10).all()

    shared_with_me = db.session.query(File).join(
        db.aliased(File, name='sf'),
        File.id == File.id
    )

    # Files shared with me count
    from models import SharedFile
    shared_count = SharedFile.query.filter_by(shared_with=user_id).filter(
        SharedFile.revoked_at.is_(None)
    ).count()

    # Recent activity
    recent_activity = ActivityLog.query.filter_by(user_id=user_id).order_by(
        ActivityLog.created_at.desc()
    ).limit(10).all()

    # File type breakdown
    from sqlalchemy import func
    type_breakdown = db.session.query(
        File.file_extension, func.count(File.id)
    ).filter_by(owner_id=user_id, is_deleted=False).group_by(File.file_extension).all()

    return jsonify({
        'user': user.to_dict(),
        'recent_files': [f.to_dict() for f in recent_files],
        'shared_with_me_count': shared_count,
        'recent_activity': [a.to_dict() for a in recent_activity],
        'type_breakdown': {ext or 'other': count for ext, count in type_breakdown},
    })