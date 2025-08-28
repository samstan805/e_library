from flask import Flask, render_template, request, redirect, url_for, flash, send_from_directory
from flask_sqlalchemy import SQLAlchemy
from flask_login import LoginManager, login_user, logout_user, login_required, current_user, UserMixin  # type: ignore
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename
from itsdangerous import URLSafeTimedSerializer, BadSignature, SignatureExpired
from sqlalchemy import or_
from functools import wraps
from datetime import datetime
from dotenv import load_dotenv
import os

# -------------------
# App & Config
# -------------------
basedir = os.path.abspath(os.path.dirname(__file__))
load_dotenv(os.path.join(basedir, ".env"), override=True)

app = Flask(__name__)
app.config['SECRET_KEY'] = os.getenv('SECRET_KEY', 'change_me_secret')
app.config['SECURITY_PASSWORD_SALT'] = os.getenv('SECURITY_PASSWORD_SALT', 'change_me_salt')
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///' + os.path.join(basedir, 'library.db')
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

# Email (SMTP) settings
app.config['MAIL_SERVER'] = os.getenv('MAIL_SERVER', 'smtp.gmail.com')
app.config['MAIL_PORT'] = int(os.getenv('MAIL_PORT', '587'))
app.config['MAIL_USE_TLS'] = os.getenv('MAIL_USE_TLS', 'True') == 'True'
app.config['MAIL_USERNAME'] = os.getenv('MAIL_USERNAME')
app.config['MAIL_PASSWORD'] = os.getenv('MAIL_PASSWORD')
app.config['MAIL_DEFAULT_SENDER'] = os.getenv('MAIL_DEFAULT_SENDER', app.config['MAIL_USERNAME'])

# Uploads
UPLOAD_FOLDER = os.path.join(basedir, 'static', 'uploads')
os.makedirs(UPLOAD_FOLDER, exist_ok=True)
app.config['UPLOAD_FOLDER'] = UPLOAD_FOLDER
ALLOWED_EXTENSIONS = {'pdf', 'epub', 'txt', 'doc', 'docx'}

# -------------------
# Init extensions
# -------------------
db = SQLAlchemy(app)
login_manager = LoginManager(app)
login_manager.login_view = 'login'
login_manager.login_message_category = 'warning'

# Token serializer for password reset
serializer = URLSafeTimedSerializer(app.config['SECRET_KEY'])

# -------------------
# Models
# -------------------
class User(db.Model, UserMixin):  # type: ignore
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(120), nullable=False)
    email = db.Column(db.String(120), unique=True, nullable=False)
    password_hash = db.Column(db.String(200), nullable=False)
    is_admin = db.Column(db.Boolean, default=False)
    registered_on = db.Column(db.DateTime, default=datetime.utcnow)

    def set_password(self, password):
        self.password_hash = generate_password_hash(password)

    def check_password(self, password):
        return check_password_hash(self.password_hash, password)

    def get_reset_token(self):
        return serializer.dumps(self.email, salt=app.config['SECURITY_PASSWORD_SALT'])

    @staticmethod
    def verify_reset_token(token, max_age=3600):
        try:
            email = serializer.loads(token, salt=app.config['SECURITY_PASSWORD_SALT'], max_age=max_age)
        except (BadSignature, SignatureExpired):
            return None
        return User.query.filter_by(email=email).first()

class Book(db.Model):  # type: ignore
    id = db.Column(db.Integer, primary_key=True)
    title = db.Column(db.String(250), nullable=False)
    author = db.Column(db.String(250))
    subject = db.Column(db.String(150))
    description = db.Column(db.Text)
    filename = db.Column(db.String(250))
    copies = db.Column(db.Integer, default=1)
    uploaded_on = db.Column(db.DateTime, default=datetime.utcnow)

class Borrow(db.Model):  # type: ignore
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'))
    book_id = db.Column(db.Integer, db.ForeignKey('book.id'))
    borrow_date = db.Column(db.DateTime, default=datetime.utcnow)
    return_date = db.Column(db.DateTime, nullable=True)
    returned = db.Column(db.Boolean, default=False)

    user = db.relationship('User', backref='borrows')
    book = db.relationship('Book', backref='borrows')

@login_manager.user_loader
def load_user(user_id):
    return User.query.get(int(user_id))

# -------------------
# Helpers
# -------------------
def allowed_file(filename):
    return '.' in filename and filename.rsplit('.', 1)[1].lower() in ALLOWED_EXTENSIONS

def admin_required(f):
    @wraps(f)
    def wrapper(*args, **kwargs):
        if not current_user.is_authenticated or not current_user.is_admin:
            flash('Admin access required', 'danger')
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return wrapper

# -------------------
# Routes — Public
# -------------------
@app.route('/')
def index():
    q = request.args.get('q', '').strip()
    if q:
        books = Book.query.filter(
            or_(Book.title.ilike(f'%{q}%'),
                Book.author.ilike(f'%{q}%'),
                Book.subject.ilike(f'%{q}%'))
        ).order_by(Book.uploaded_on.desc()).all()
    else:
        books = Book.query.order_by(Book.uploaded_on.desc()).all()
    return render_template('index.html', books=books, q=q)

@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        username = request.form.get('username')
        email = request.form.get('email')
        password = request.form.get('password')

        if not all([username, email, password]):
            flash('Please fill all fields', 'warning')
            return redirect(url_for('register'))
        if User.query.filter_by(email=email).first():
            flash('Email already registered', 'danger')
            return redirect(url_for('register'))

        user = User(username=username, email=email)
        user.set_password(password)
        db.session.add(user)
        db.session.commit()
        flash('Account created. Please login.', 'success')
        return redirect(url_for('login'))
    return render_template('register.html')

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        email = request.form.get('email')
        password = request.form.get('password')
        user = User.query.filter_by(email=email).first()
        if not user or not user.check_password(password):
            flash('Invalid email or password', 'danger')
            return redirect(url_for('login'))
        login_user(user)
        flash('Logged in successfully', 'success')
        next_url = request.args.get('next')
        return redirect(next_url or url_for('index'))
    return render_template('login.html')

@app.route('/logout')
def logout():
    logout_user()
    flash('Logged out', 'info')
    return redirect(url_for('index'))

# -------------------
# Password Reset
# -------------------
def send_reset_email(to_email, token):
    """Send reset email using SMTP settings from environment.
    Uses smtplib to avoid external dependencies.
    """
    import smtplib
    from email.mime.text import MIMEText
    from email.utils import formataddr

    reset_link = url_for('reset_password_token', token=token, _external=True)
    body = f"""Hello,

You requested to reset your password on E-Library.
Click the link below to reset your password (valid for 1 hour):

{reset_link}

If you did not request this, please ignore this email.
"""
    msg = MIMEText(body)
    sender = app.config['MAIL_DEFAULT_SENDER'] or app.config['MAIL_USERNAME']
    msg['Subject'] = 'E-Library Password Reset'
    msg['From'] = formataddr(('E-Library', sender))
    msg['To'] = to_email

    server = app.config['MAIL_SERVER']
    port = app.config['MAIL_PORT']
    username = app.config['MAIL_USERNAME']
    password = app.config['MAIL_PASSWORD']
    use_tls = app.config['MAIL_USE_TLS']

    if not (server and port and username and password):
        # For development without SMTP, just print to console
        print('--- PASSWORD RESET EMAIL (DEV) ---')
        print('To:', to_email)
        print('Body:\n', body)
        print('----------------------------------')
        return True

    smtp = smtplib.SMTP(server, port)
    try:
        if use_tls:
            smtp.starttls()
        smtp.login(username, password)
        smtp.sendmail(sender, [to_email], msg.as_string())
    finally:
        smtp.quit()
    return True

@app.route('/reset_password', methods=['GET', 'POST'])
def reset_password_request():
    if request.method == 'POST':
        email = request.form.get('email')
        user = User.query.filter_by(email=email).first()
        # Prevent account enumeration by always showing same message
        if user:
            token = user.get_reset_token()
            send_reset_email(email, token)
        flash('If an account with that email exists, a reset link has been sent.', 'info')
        return redirect(url_for('login'))
    return render_template('reset_request.html')

@app.route('/reset_password/<token>', methods=['GET', 'POST'])
def reset_password_token(token):
    user = User.verify_reset_token(token)
    if not user:
        flash('Invalid or expired reset link.', 'danger')
        return redirect(url_for('reset_password_request'))
    if request.method == 'POST':
        password = request.form.get('password')
        confirm = request.form.get('confirm')
        if not password or password != confirm:
            flash('Passwords do not match.', 'warning')
            return redirect(request.url)
        user.set_password(password)
        db.session.commit()
        flash('Password updated. Please login.', 'success')
        return redirect(url_for('login'))
    return render_template('reset_token.html')

# -------------------
# Books: view/download/borrow
# -------------------
@app.route('/book/<int:book_id>')
def book_detail(book_id):
    book = Book.query.get_or_404(book_id)
    return render_template('book_detail.html', book=book)

@app.route('/download/<int:book_id>')
@login_required
def download(book_id):
    book = Book.query.get_or_404(book_id)
    if not book.filename:
        flash('No file attached to this book', 'warning')
        return redirect(url_for('book_detail', book_id=book_id))
    return send_from_directory(app.config['UPLOAD_FOLDER'], book.filename, as_attachment=True)

@app.route('/borrow/<int:book_id>')
@login_required
def borrow(book_id):
    book = Book.query.get_or_404(book_id)
    if book.copies < 1:
        flash('No copies available', 'warning')
        return redirect(url_for('book_detail', book_id=book_id))
    record = Borrow(user_id=current_user.id, book_id=book.id)
    book.copies -= 1
    db.session.add(record)
    db.session.commit()
    flash('Book borrowed successfully', 'success')
    return redirect(url_for('my_borrows'))

@app.route('/my_borrows')
@login_required
def my_borrows():
    borrows = Borrow.query.filter_by(user_id=current_user.id).order_by(Borrow.borrow_date.desc()).all()
    return render_template('borrow_list.html', borrows=borrows)

@app.route('/return/<int:borrow_id>')
@login_required
def return_book(borrow_id):
    rec = Borrow.query.get_or_404(borrow_id)
    if rec.user_id != current_user.id and not current_user.is_admin:
        flash('Not allowed', 'danger')
        return redirect(url_for('index'))
    if rec.returned:
        flash('Already returned', 'info')
        return redirect(url_for('my_borrows'))
    rec.returned = True
    rec.return_date = datetime.utcnow()
    rec.book.copies += 1
    db.session.commit()
    flash('Book returned. Thank you!', 'success')
    return redirect(url_for('my_borrows'))

# -------------------
# Admin: upload/manage books
# -------------------
@app.route('/admin/upload', methods=['GET', 'POST'])
@login_required
def upload_book():
    if not current_user.is_admin:
        flash('Admin access required', 'danger')
        return redirect(url_for('index'))
    if request.method == 'POST':
        title = request.form.get('title')
        author = request.form.get('author')
        subject = request.form.get('subject')
        description = request.form.get('description')
        copies = int(request.form.get('copies') or 1)
        file = request.files.get('file')
        filename = None
        if file and allowed_file(file.filename):
            safe = secure_filename(f"{int(datetime.utcnow().timestamp())}_{file.filename}")
            file.save(os.path.join(app.config['UPLOAD_FOLDER'], safe))
            filename = safe
        book = Book(title=title, author=author, subject=subject, description=description, filename=filename, copies=copies)
        db.session.add(book)
        db.session.commit()
        flash('Book uploaded', 'success')
        return redirect(url_for('admin_books'))
    return render_template('upload_book.html')

@app.route('/admin/books')
@login_required
def admin_books():
    if not current_user.is_admin:
        flash('Admin access required', 'danger')
        return redirect(url_for('index'))
    books = Book.query.order_by(Book.uploaded_on.desc()).all()
    return render_template('admin_books.html', books=books)

@app.route('/admin/delete/<int:book_id>', methods=['POST'])
@login_required
def delete_book(book_id):
    if not current_user.is_admin:
        flash('Admin access required', 'danger')
        return redirect(url_for('index'))
    book = Book.query.get_or_404(book_id)
    if book.filename:
        try:
            os.remove(os.path.join(app.config['UPLOAD_FOLDER'], book.filename))
        except OSError:
            pass
    db.session.delete(book)
    db.session.commit()
    flash('Book deleted', 'success')
    return redirect(url_for('admin_books'))

# -------------------
# Main
# -------------------
if __name__ == '__main__':
    with app.app_context():
        db.create_all()
    app.run(debug=True)