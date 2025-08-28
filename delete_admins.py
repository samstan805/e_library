from app import db, User, app

with app.app_context():
    admins = User.query.filter_by(is_admin=True).all()
    for admin in admins:
        db.session.delete(admin)
    db.session.commit()
    print("All admin users deleted.")
