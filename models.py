from datetime import datetime, timezone
import uuid
from flask_sqlalchemy import SQLAlchemy
from flask_bcrypt import Bcrypt

db = SQLAlchemy()
bcrypt = Bcrypt()


def generate_uuid():
    return str(uuid.uuid4())


# ──────────────────────────────────────────────────────────────
# USER MODEL
# ──────────────────────────────────────────────────────────────
class User(db.Model):
    __tablename__ = 'users'

    # ── Exact columns from your database ──────────────────
    id                 = db.Column(db.String(36), primary_key=True, default=generate_uuid)
    username           = db.Column(db.String(50), unique=True, nullable=False)
    email              = db.Column(db.String(255), unique=True, nullable=False)
    password_hash      = db.Column(db.String(255), nullable=False)
    is_admin           = db.Column(db.Boolean, default=False)
    is_verified        = db.Column(db.Boolean, default=False)
    is_suspended       = db.Column(db.Boolean, default=False)
    two_factor_enabled = db.Column(db.Boolean, default=False)
    two_factor_secret  = db.Column(db.String(64))
    storage_used       = db.Column(db.BigInteger, default=0)
    storage_quota      = db.Column(db.BigInteger, default=10737418240)  # 10GB
    login_attempts     = db.Column(db.Integer, default=0)
    locked_until       = db.Column(db.DateTime(timezone=True))
    created_at         = db.Column(db.DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))
    updated_at         = db.Column(db.DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), onupdate=lambda: datetime.now(timezone.utc))

    # ── Relationships ──────────────────────────────────────
    files         = db.relationship('File', backref='owner', lazy='dynamic', foreign_keys='File.owner_id')
    folders       = db.relationship('Folder', backref='owner', lazy='dynamic')
    notifications = db.relationship('Notification', backref='user', lazy='dynamic')

    # ── Methods ───────────────────────────────────────────
    def set_password(self, password):
        self.password_hash = bcrypt.generate_password_hash(password).decode('utf-8')

    def check_password(self, password):
        return bcrypt.check_password_hash(self.password_hash, password)

    def is_locked(self):
        if self.locked_until and self.locked_until > datetime.now(timezone.utc):
            return True
        return False

    def get_storage_percent(self):
        if not self.storage_quota or self.storage_quota == 0:
            return 0
        return round((self.storage_used / self.storage_quota) * 100, 1)

    def to_dict(self, include_private=False):
        data = {
            'id':                 self.id,
            'username':           self.username,
            'email':              self.email,
            'full_name':          self.username,   # fallback — no full_name column
            'is_admin':           self.is_admin,
            'is_verified':        self.is_verified,
            'is_suspended':       self.is_suspended,
            'two_factor_enabled': self.two_factor_enabled,
            'storage_used':       self.storage_used or 0,
            'storage_quota':      self.storage_quota or 10737418240,
            'storage_percent':    self.get_storage_percent(),
            'created_at':         self.created_at.isoformat() if self.created_at else None,
        }
        if include_private:
            data['login_attempts'] = self.login_attempts
            data['locked_until']   = self.locked_until.isoformat() if self.locked_until else None
        return data


# ──────────────────────────────────────────────────────────────
# EMAIL TOKEN MODEL
# ──────────────────────────────────────────────────────────────
class EmailToken(db.Model):
    __tablename__ = 'email_tokens'

    id         = db.Column(db.String(36), primary_key=True, default=generate_uuid)
    user_id    = db.Column(db.String(36), db.ForeignKey('users.id', ondelete='CASCADE'), nullable=False)
    token      = db.Column(db.String(255), unique=True, nullable=False)
    token_type = db.Column(db.String(20), nullable=False)
    expires_at = db.Column(db.DateTime(timezone=True), nullable=False)
    used_at    = db.Column(db.DateTime(timezone=True))
    created_at = db.Column(db.DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))

    user = db.relationship('User', backref=db.backref('email_tokens', lazy='dynamic'))

    def is_valid(self):
        return self.used_at is None and self.expires_at > datetime.now(timezone.utc)


# ──────────────────────────────────────────────────────────────
# FOLDER MODEL
# ──────────────────────────────────────────────────────────────
class Folder(db.Model):
    __tablename__ = 'folders'

    id         = db.Column(db.String(36), primary_key=True, default=generate_uuid)
    owner_id   = db.Column(db.String(36), db.ForeignKey('users.id', ondelete='CASCADE'), nullable=False)
    parent_id  = db.Column(db.String(36), db.ForeignKey('folders.id', ondelete='CASCADE'))
    name       = db.Column(db.String(255), nullable=False)
    color      = db.Column(db.String(7), default='#6366f1')
    is_starred = db.Column(db.Boolean, default=False)
    created_at = db.Column(db.DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))
    updated_at = db.Column(db.DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), onupdate=lambda: datetime.now(timezone.utc))

    children = db.relationship('Folder', backref=db.backref('parent', remote_side='Folder.id'), lazy='dynamic')
    files    = db.relationship('File', backref='folder', lazy='dynamic')

    def to_dict(self):
        return {
            'id':         self.id,
            'name':       self.name,
            'color':      self.color,
            'parent_id':  self.parent_id,
            'is_starred': self.is_starred,
            'created_at': self.created_at.isoformat() if self.created_at else None,
        }


# ──────────────────────────────────────────────────────────────
# FILE MODEL
# ──────────────────────────────────────────────────────────────
class File(db.Model):
    __tablename__ = 'files'

    id             = db.Column(db.String(36), primary_key=True, default=generate_uuid)
    owner_id       = db.Column(db.String(36), db.ForeignKey('users.id', ondelete='CASCADE'), nullable=False)
    folder_id      = db.Column(db.String(36), db.ForeignKey('folders.id', ondelete='SET NULL'))
    original_name  = db.Column(db.String(500), nullable=False)
    stored_name    = db.Column(db.String(500), nullable=False)
    file_path      = db.Column(db.String(1000), nullable=False)
    mime_type      = db.Column(db.String(100))
    file_size      = db.Column(db.BigInteger, nullable=False)
    file_extension = db.Column(db.String(20))
    encryption_key = db.Column(db.String(500))
    iv             = db.Column(db.String(100))
    checksum       = db.Column(db.String(64))
    is_encrypted   = db.Column(db.Boolean, default=True)
    is_starred     = db.Column(db.Boolean, default=False)
    is_deleted     = db.Column(db.Boolean, default=False)
    deleted_at     = db.Column(db.DateTime(timezone=True))
    version        = db.Column(db.Integer, default=1)
    download_count = db.Column(db.Integer, default=0)
    created_at     = db.Column(db.DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))
    updated_at     = db.Column(db.DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), onupdate=lambda: datetime.now(timezone.utc))

    shares = db.relationship('SharedFile', backref='file', lazy='dynamic', foreign_keys='SharedFile.file_id')

    def format_size(self):
        size = self.file_size
        for unit in ['B', 'KB', 'MB', 'GB']:
            if size < 1024:
                return f"{size:.1f} {unit}"
            size /= 1024
        return f"{size:.1f} TB"

    def to_dict(self):
        return {
            'id':             self.id,
            'name':           self.original_name,
            'size':           self.file_size,
            'size_formatted': self.format_size(),
            'mime_type':      self.mime_type,
            'extension':      self.file_extension,
            'folder_id':      self.folder_id,
            'is_starred':     self.is_starred,
            'is_deleted':     self.is_deleted,
            'is_encrypted':   self.is_encrypted,
            'version':        self.version,
            'download_count': self.download_count,
            'created_at':     self.created_at.isoformat() if self.created_at else None,
            'updated_at':     self.updated_at.isoformat() if self.updated_at else None,
            'owner_id':       self.owner_id,
        }


# ──────────────────────────────────────────────────────────────
# SHARED FILE MODEL
# ──────────────────────────────────────────────────────────────
class SharedFile(db.Model):
    __tablename__ = 'shared_files'

    id                 = db.Column(db.String(36), primary_key=True, default=generate_uuid)
    file_id            = db.Column(db.String(36), db.ForeignKey('files.id', ondelete='CASCADE'), nullable=False)
    shared_by          = db.Column(db.String(36), db.ForeignKey('users.id', ondelete='CASCADE'), nullable=False)
    shared_with        = db.Column(db.String(36), db.ForeignKey('users.id', ondelete='CASCADE'))
    share_token        = db.Column(db.String(255), unique=True)
    share_password_hash = db.Column(db.String(255))
    permission         = db.Column(db.String(20), default='view')
    is_public          = db.Column(db.Boolean, default=False)
    is_one_time        = db.Column(db.Boolean, default=False)
    download_count     = db.Column(db.Integer, default=0)
    max_downloads      = db.Column(db.Integer)
    expires_at         = db.Column(db.DateTime(timezone=True))
    accessed_at        = db.Column(db.DateTime(timezone=True))
    revoked_at         = db.Column(db.DateTime(timezone=True))
    created_at         = db.Column(db.DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))

    sharer    = db.relationship('User', foreign_keys=[shared_by],   backref=db.backref('shared_by_me',   lazy='dynamic'))
    recipient = db.relationship('User', foreign_keys=[shared_with], backref=db.backref('shared_with_me', lazy='dynamic'))

    def is_valid(self):
        if self.revoked_at:
            return False
        if self.expires_at and self.expires_at < datetime.now(timezone.utc):
            return False
        if self.max_downloads and self.download_count >= self.max_downloads:
            return False
        return True

    def check_password(self, password):
        if not self.share_password_hash:
            return True
        return bcrypt.check_password_hash(self.share_password_hash, password)

    def to_dict(self):
        return {
            'id':             self.id,
            'file_id':        self.file_id,
            'shared_by':      self.shared_by,
            'shared_with':    self.shared_with,
            'share_token':    self.share_token,
            'permission':     self.permission,
            'is_public':      self.is_public,
            'is_one_time':    self.is_one_time,
            'download_count': self.download_count,
            'max_downloads':  self.max_downloads,
            'expires_at':     self.expires_at.isoformat() if self.expires_at else None,
            'created_at':     self.created_at.isoformat() if self.created_at else None,
        }


# ──────────────────────────────────────────────────────────────
# ACTIVITY LOG MODEL
# ──────────────────────────────────────────────────────────────
class ActivityLog(db.Model):
    __tablename__ = 'activity_logs'

    id            = db.Column(db.String(36), primary_key=True, default=generate_uuid)
    user_id       = db.Column(db.String(36), db.ForeignKey('users.id', ondelete='SET NULL'))
    action        = db.Column(db.String(50), nullable=False)
    resource_type = db.Column(db.String(20))
    resource_id   = db.Column(db.String(36))
    resource_name = db.Column(db.String(500))
    details       = db.Column(db.JSON)
    ip_address    = db.Column(db.String(45))
    user_agent    = db.Column(db.String(500))
    status        = db.Column(db.String(20), default='success')
    created_at    = db.Column(db.DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))

    user = db.relationship('User', backref=db.backref('activity_logs', lazy='dynamic'))

    def to_dict(self):
        return {
            'id':            self.id,
            'user_id':       self.user_id,
            'action':        self.action,
            'resource_type': self.resource_type,
            'resource_id':   self.resource_id,
            'resource_name': self.resource_name,
            'details':       self.details,
            'ip_address':    self.ip_address,
            'status':        self.status,
            'created_at':    self.created_at.isoformat() if self.created_at else None,
        }


# ──────────────────────────────────────────────────────────────
# NOTIFICATION MODEL
# ──────────────────────────────────────────────────────────────
class Notification(db.Model):
    __tablename__ = 'notifications'

    id         = db.Column(db.String(36), primary_key=True, default=generate_uuid)
    user_id    = db.Column(db.String(36), db.ForeignKey('users.id', ondelete='CASCADE'), nullable=False)
    type       = db.Column(db.String(50), nullable=False)
    title      = db.Column(db.String(255), nullable=False)
    message    = db.Column(db.Text)
    data       = db.Column(db.JSON)
    is_read    = db.Column(db.Boolean, default=False)
    created_at = db.Column(db.DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))

    def to_dict(self):
        return {
            'id':         self.id,
            'type':       self.type,
            'title':      self.title,
            'message':    self.message,
            'data':       self.data,
            'is_read':    self.is_read,
            'created_at': self.created_at.isoformat() if self.created_at else None,
        }