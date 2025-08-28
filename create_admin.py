from app import db, User
## getpass import removed; use input instead
import sys


from app import app

with app.app_context():
    username = input("Enter admin username: ")
    email = input("Enter admin email: ")
    password = input("Enter admin password: ")

    # Check if admin already exists
    existing_user = User.query.filter((User.username == username) | (User.email == email)).first()
    if existing_user:
        print("❌ Admin with this username or email already exists.")
        sys.exit(1)

    # Create admin user
    admin = User(username=username, email=email, is_admin=True)
    admin.set_password(password)

    # Save to database
    db.session.add(admin)
    db.session.commit()

    print("✅ Admin account created successfully!")