# E-Library System (Flask)

A simple Electronic Library System with user accounts, admin panel, book upload/download, search, virtual borrowing, and password reset via email.

## Quick Start

```bash
python -m venv venv
# Windows: venv\Scripts\activate
# Linux/Mac: source venv/bin/activate

pip install -r requirements.txt

# Setup env
cp .env.example .env   # then edit .env with your values

# Create admin
python create_admin.py

# Run
python app.py