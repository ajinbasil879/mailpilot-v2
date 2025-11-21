from flask import Flask, jsonify, request, session, redirect
from flask_cors import CORS
from flask_sqlalchemy import SQLAlchemy
from werkzeug.security import check_password_hash
from config import Config 
from flask_sqlalchemy import SQLAlchemy
from werkzeug.security import generate_password_hash, check_password_hash
import os
from datetime import datetime
import base64

app = Flask(__name__)
CORS(app, supports_credentials=True, resources={r"/api/*": {"origins": "http://localhost:5173"}})
app.config.from_object(Config)
app.config['GMAIL_SCOPES'] = [
    "https://www.googleapis.com/auth/gmail.modify",
    "https://www.googleapis.com/auth/userinfo.email",
    "openid",
    "https://www.googleapis.com/auth/userinfo.profile",
    "https://www.googleapis.com/auth/gmail.readonly"
]
db = SQLAlchemy(app)

# --- Database Models ---
class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    password_hash = db.Column(db.String(120), nullable=True)
    company_info = db.relationship('CompanyInfo', backref='user', uselist=False)
    email_accounts = db.relationship('EmailAccount', backref='user', lazy=True)

class CompanyInfo(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    company_name = db.Column(db.String(100), nullable=False)
    industry = db.Column(db.String(100))
    address = db.Column(db.Text)
    phone = db.Column(db.String(20))
    website = db.Column(db.String(100))
    description = db.Column(db.Text)

class EmailAccount(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    email = db.Column(db.String(120), nullable=False)
    access_token = db.Column(db.Text, nullable=False)
    refresh_token = db.Column(db.Text, nullable=False)
    token_expiry = db.Column(db.DateTime)
    provider = db.Column(db.String(50), default='gmail')

class ApiKey(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    key = db.Column(db.Text, nullable=False)

class EmailAnalysisCache(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    message_id = db.Column(db.String(255), nullable=False, unique=True)
    category = db.Column(db.String(50), nullable=False)
    relevance_score = db.Column(db.Float, nullable=False)
    is_essential = db.Column(db.Boolean, nullable=False)
    reasoning = db.Column(db.Text, nullable=True)
    analyzed_at = db.Column(db.DateTime, default=datetime.utcnow)

    def to_dict(self):
        return {
            "category": EmailCategory(self.category),
            "relevance_score": self.relevance_score,
            "is_essential": self.is_essential,
            "reasoning": self.reasoning,
        }

# --- Helper Functions ---
# --- Helper Functions ---

# MOVE THIS FUNCTION OUT so it is available globally
def _decode_body(part):
    data = part.get('body', {}).get('data')
    if data:
        decoded_bytes = base64.urlsafe_b64decode(data.encode('UTF-8'))
        return decoded_bytes.decode('utf-8', errors='replace')
    return ''

def _extract_email_body(message):
    # The inner definition of _decode_body is removed from here
    
    body_text, body_html = '', ''
    payload = message.get('payload', {})
    if payload.get('mimeType') == 'text/plain':
        body_text = _decode_body(payload)
    elif payload.get('mimeType') == 'text/html':
        body_html = _decode_body(payload)
    else:
        for part in payload.get('parts', []) or []:
            if part.get('mimeType') == 'text/html' and not body_html:
                body_html = _decode_body(part)
            elif part.get('mimeType') == 'text/plain' and not body_text:
                body_text = _decode_body(part)
    if body_text:
        return body_text[:1000]
    elif body_html:
        import re
        return re.sub('<[^<]+?>', '', body_html)[:1000]
    return ''

def _refresh_credentials_if_needed(email_account):
    credentials = Credentials(
        token=email_account.access_token, refresh_token=email_account.refresh_token,
        token_uri=app.config['GOOGLE_TOKEN_URL'], client_id=app.config['GOOGLE_CLIENT_ID'],
        client_secret=app.config['GOOGLE_CLIENT_SECRET'], scopes=app.config['GMAIL_SCOPES']
    )
    if credentials.expired and credentials.refresh_token:
        try:
            credentials.refresh(Request())
            email_account.access_token = credentials.token
            email_account.token_expiry = credentials.expiry
            db.session.commit()
        except Exception as e:
            raise Exception(f'Your Gmail access has expired. Please reconnect your Gmail account. Error: {str(e)}')
    return credentials
def _get_or_create_label(service, label_name):
    """Helper to find a label ID by name, or create it if missing."""
    try:
        results = service.users().labels().list(userId='me').execute()
        labels = results.get('labels', [])
        
        # Search for existing label
        for label in labels:
            if label['name'].lower() == label_name.lower():
                return label['id']
        
        # Create if not found
        label_object = {
            'name': label_name,
            'labelListVisibility': 'labelShow',
            'messageListVisibility': 'show'
        }
        created_label = service.users().labels().create(userId='me', body=label_object).execute()
        return created_label['id']
    except Exception as e:
        print(f"Error creating label: {e}")
        return None

# --- Core Routes ---


@app.route('/api/register', methods=['POST'])
def register_api():
    data = request.json
    username = data.get('username')
    password = data.get('password')
    
    if User.query.filter_by(username=username).first():
        return jsonify({'error': 'Username already exists'}), 400
        
    user = User(username=username, password_hash=generate_password_hash(password))
    db.session.add(user)
    db.session.commit()
    
    session['user_id'] = user.id
    return jsonify({'success': True, 'userId': user.id})

@app.route('/api/login', methods=['POST']) # Changed URL to /api/login and removed GET
def login_api():
    # 1. Get data from React's JSON request
    data = request.json
    if not data:
        return jsonify({'error': 'Missing data'}), 400
        
    username = data.get('username')
    password = data.get('password')

    # 2. Verify User
    user = User.query.filter_by(username=username).first()
    
    if user and check_password_hash(user.password_hash, password):
        # 3. Set Session (Log them in)
        session['user_id'] = user.id
        
        # 4. Return JSON Success (React will handle the redirect)
        return jsonify({
            'success': True, 
            'user_id': user.id, 
            'username': user.username
        })
    
    # 5. Return JSON Error
    return jsonify({'error': 'Invalid username or password'}), 401


const handleLogin = async () => {
  const response = await fetch('http://localhost:5000/api/login', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username, password }),
  });

  const data = await response.json();

  if (data.success) {
    // React handles the redirect!
    navigate('/dashboard'); 
  } else {
    // Show error message
    alert(data.error); 
  }
};
@app.route('/api/logout', methods=['POST'])
def logout_api():
    session.pop('user_id', None)
    return jsonify({'success': True, 'message': 'You have been logged out.'})
    
@app.route('/api/dashboard', methods=['GET'])
def dashboard_api():
    # 1. Check Auth
    if 'user_id' not in session:
        return jsonify({'error': 'Unauthorized'}), 401

    # 2. Fetch User
    user = User.query.get(session['user_id'])

    # 3. Serialize Data (Convert Database Objects to JSON Dictionaries)
    # You must manually pull out the fields you need.
    
    # Process Email Accounts
    accounts_data = []
    for account in user.email_accounts:
        accounts_data.append({
            'id': account.id,
            'email': account.email,
            'provider': account.provider
        })

    # Process Company Info (Handle case where it might be None)
    company_data = None
    if user.company_info:
        company_data = {
            'company_name': user.company_info.company_name,
            'industry': user.company_info.industry,
            'phone': user.company_info.phone
        }

    # 4. Return JSON
    return jsonify({
        'username': user.username,
        'email_accounts': accounts_data,
        'company_info': company_data
    })

# --- Company & API Key Routes ---
@app.route('/api/company_info', methods=['GET', 'POST'])
def company_info_api():
    # 1. Check Auth
    if 'user_id' not in session:
        return jsonify({'error': 'Unauthorized'}), 401
    
    user = User.query.get(session['user_id'])

    # --- HANDLE POST (Saving Data) ---
    if request.method == 'POST':
        data = request.json # Get JSON from React
        
        # Extract fields safely
        company_name = data.get('company_name')
        industry = data.get('industry')
        address = data.get('address')
        phone = data.get('phone')
        website = data.get('website')
        description = data.get('description')
        
        if not company_name or not description:
             return jsonify({'error': 'Company Name and Description are required'}), 400

        # Update or Create
        if user.company_info:
            user.company_info.company_name = company_name
            user.company_info.industry = industry
            user.company_info.address = address
            user.company_info.phone = phone
            user.company_info.website = website
            user.company_info.description = description
        else:
            new_info = CompanyInfo(
                user_id=user.id,
                company_name=company_name,
                industry=industry,
                address=address,
                phone=phone,
                website=website,
                description=description
            )
            db.session.add(new_info)
        
        db.session.commit()
        return jsonify({'success': True, 'message': 'Company info saved!'})

    # --- HANDLE GET (Fetching Data) ---
    # If the user hasn't set up info yet, return null or empty values
    if not user.company_info:
        return jsonify({'company_info': None})

    # Serialize data for React
    return jsonify({
        'company_info': {
            'company_name': user.company_info.company_name,
            'industry': user.company_info.industry,
            'address': user.company_info.address,
            'phone': user.company_info.phone,
            'website': user.company_info.website,
            'description': user.company_info.description
        }
    })

@app.route('/api/api_key', methods=['GET', 'POST'])
def api_key_api():
    # 1. Check Auth
    if 'user_id' not in session:
        return jsonify({'error': 'Unauthorized'}), 401
    
    user = User.query.get(session['user_id'])
    
    # --- HANDLE POST (Saving the Key) ---
    if request.method == 'POST':
        data = request.json
        api_key_value = data.get('api_key')
        
        if not api_key_value:
            return jsonify({'error': 'API Key is required'}), 400
        
        existing_key = ApiKey.query.filter_by(user_id=user.id).first()
        
        if existing_key:
            existing_key.key = api_key_value
        else:
            new_key = ApiKey(user_id=user.id, key=api_key_value)
            db.session.add(new_key)
        
        db.session.commit()
        return jsonify({'success': True, 'message': 'API key saved successfully!'})
    
    # --- HANDLE GET (Fetching the Key) ---
    existing_key = ApiKey.query.filter_by(user_id=user.id).first()
    
    # Return the key if it exists, otherwise null
    return jsonify({
        'api_key': existing_key.key if existing_key else None
    })

# --- Google OAuth Routes ---

@app.route('/api/google_login') # Standardize on /api/ prefix
def google_login():
    if 'user_id' not in session:
        return jsonify({'error': 'Unauthorized'}), 401
    
    flow = Flow.from_client_config(
        {
            "web": {
                "client_id": app.config['GOOGLE_CLIENT_ID'],
                "client_secret": app.config['GOOGLE_CLIENT_SECRET'],
                "auth_uri": app.config['GOOGLE_AUTH_URL'],
                "token_uri": app.config['GOOGLE_TOKEN_URL'],
                # Ensure this matches your Google Console exactly
                "redirect_uris": [app.config['GOOGLE_REDIRECT_URI']] 
            }
        },
        scopes=app.config['GMAIL_SCOPES']
    )
    
    flow.redirect_uri = app.config['GOOGLE_REDIRECT_URI']
    authorization_url, state = flow.authorization_url(
        access_type='offline', include_granted_scopes='true', prompt='consent'
    )
    
    session['oauth_state'] = state
    session.modified = True
    
    # ERROR FIX: Return JSON, do not redirect server-side
    return jsonify({'url': authorization_url})

@app.route('/api/reconnect_gmail/<int:email_id>')
def reconnect_gmail(email_id):
    if 'user_id' not in session:
        return jsonify({'error': 'Unauthorized'}), 401
    
    email_account = EmailAccount.query.get_or_404(email_id)
    if email_account.user_id != session['user_id']:
        return jsonify({'error': 'Access denied'}), 403
    
    session['reconnect_email_id'] = email_id
    session.modified = True
    
    # Reuse the logic from google_login to generate URL
    # (Or better, just call the google_login logic internally, 
    # but for now, returning the redirect URL is key)
    return google_login()
    
@app.route('/oauth2callback')
def oauth2callback():
    # 1. If user isn't logged in, send them to React Login page
    if 'user_id' not in session:
        return redirect("http://localhost:5173/") 
    
    code = request.args.get('code')
    state = request.args.get('state')
    
    # 2. Verify State (Security check)
    if state != session.get('oauth_state'):
        # Redirect to React Dashboard with error param
        return redirect("http://localhost:5173/dashboard?error=state_mismatch")
    
    try:
        # 3. Exchange Code for Token
        flow = Flow.from_client_config(
            {
                "web": {
                    "client_id": app.config['GOOGLE_CLIENT_ID'],
                    "client_secret": app.config['GOOGLE_CLIENT_SECRET'],
                    "auth_uri": app.config['GOOGLE_AUTH_URL'],
                    "token_uri": app.config['GOOGLE_TOKEN_URL'],
                    # IMPORTANT: This must match what you set in Google Console
                    "redirect_uris": [app.config['GOOGLE_REDIRECT_URI']]
                }
            },
            scopes=app.config['GMAIL_SCOPES']
        )
        flow.redirect_uri = app.config['GOOGLE_REDIRECT_URI']
        
        flow.fetch_token(code=code)
        credentials = flow.credentials
        
        # 4. Get User Info from Google
        userinfo_response = requests.get(
            app.config['GOOGLE_USERINFO_URL'],
            headers={'Authorization': f'Bearer {credentials.token}'}
        )
        userinfo = userinfo_response.json()
        
        # 5. Save/Update in Database
        reconnect_email_id = session.pop('reconnect_email_id', None)
        
        if reconnect_email_id:
            # Logic for Reconnecting existing account
            existing_account = EmailAccount.query.get(reconnect_email_id)
            if existing_account and existing_account.user_id == session['user_id']:
                existing_account.access_token = credentials.token
                existing_account.refresh_token = credentials.refresh_token
                existing_account.token_expiry = credentials.expiry
                db.session.commit()
                # Success: Redirect to React Dashboard
                return redirect("http://localhost:5173/dashboard?success=reconnected")
            else:
                return redirect("http://localhost:5173/dashboard?error=reconnect_failed")
        else:
            # Logic for Adding new account
            existing_account = EmailAccount.query.filter_by(user_id=session['user_id'], email=userinfo['email']).first()
            
            if existing_account:
                existing_account.access_token = credentials.token
                existing_account.refresh_token = credentials.refresh_token
                existing_account.token_expiry = credentials.expiry
            else:
                email_account = EmailAccount(
                    user_id=session['user_id'], email=userinfo['email'],
                    access_token=credentials.token, refresh_token=credentials.refresh_token,
                    token_expiry=credentials.expiry, provider='gmail'
                )
                db.session.add(email_account)
            
            db.session.commit()
            # Success: Redirect to React Dashboard
            return redirect("http://localhost:5173/dashboard?success=connected")
        
    except Exception as e:
        print(f"OAuth Error: {e}")
        # Failure: Redirect to React Dashboard with error
        return redirect("http://localhost:5173/dashboard?error=oauth_failed")
# --- Email Functionality Routes ---
@app.route('/api/mail/<int:email_id>/message/<message_id>', methods=['GET'])
def view_message(email_id, message_id):

    # 1. Auth Check
    if 'user_id' not in session:
        return jsonify({'error': 'Unauthorized'}), 401

    email_account = EmailAccount.query.get_or_404(email_id)
    if email_account.user_id != session['user_id']:
        return jsonify({'error': 'Access denied'}), 403

    try:
        # 2. Refresh Gmail Credentials
        credentials = _refresh_credentials_if_needed(email_account)
        service = build('gmail', 'v1', credentials=credentials)

        # 3. Fetch the Specific Email Message
        message = service.users().messages().get(
            userId='me',
            id=message_id,
            format='full'
        ).execute()

        # 4. Extract Headers
        headers = message['payload'].get('headers', [])
        subject = next((h['value'] for h in headers if h['name'] == 'Subject'), '(No Subject)')
        from_addr = next((h['value'] for h in headers if h['name'] == 'From'), 'Unknown')
        to_addr = next((h['value'] for h in headers if h['name'] == 'To'), 'Unknown')
        date = next((h['value'] for h in headers if h['name'] == 'Date'), 'Unknown')

        # 5. Extract Email Body
        body_text = ''
        body_html = ''

        payload = message.get('payload', {})

        # Plain or HTML single-part message
        if payload.get('mimeType') == 'text/plain':
            body_text = _extract_email_body(message)
        elif payload.get('mimeType') == 'text/html':
            body_html = _extract_email_body(message)

        # Multipart messages
        else:
            for part in payload.get('parts', []):
                if part.get('mimeType') == 'text/plain':
                    body_text = _decode_body(part)
                elif part.get('mimeType') == 'text/html':
                    body_html = _decode_body(part)

        # 6. Return JSON for React
        return jsonify({
            "id": message_id,
            "subject": subject,
            "from": from_addr,
            "to": to_addr,
            "date": date,
            "body_text": body_text,
            "body_html": body_html
        }), 200

    except Exception as e:
        return jsonify({"error": str(e)}), 500
@app.route('/api/mark_as_category/<int:email_id>/<message_id>', methods=['POST'])
def mark_as_category(email_id, message_id):

    # 1. Auth Check
    if 'user_id' not in session:
        return jsonify({'error': 'Unauthorized'}), 401

    email_account = EmailAccount.query.get_or_404(email_id)
    if email_account.user_id != session['user_id']:
        return jsonify({'error': 'Access denied'}), 403

    data = request.json
    category = data.get('category')

    if not category:
        return jsonify({'error': 'Category is required'}), 400

    try:
        credentials = _refresh_credentials_if_needed(email_account)
        service = build('gmail', 'v1', credentials=credentials)

        if category == "spam":
            body = {"addLabelIds": ["SPAM"], "removeLabelIds": ["INBOX"]}
            service.users().messages().modify(
                userId='me', id=message_id, body=body
            ).execute()
            message = "Email marked as Spam."

        else:
            label_name = f"MailPilot/{category}"
            label_id = _get_or_create_label(service, label_name)

            body = {"addLabelIds": [label_id]}
            service.users().messages().modify(
                userId='me', id=message_id, body=body
            ).execute()
            message = f"Email marked as {category.replace('_', ' ').title()}."

        return jsonify({"success": True, "message": message}), 200

    except Exception as e:
        return jsonify({"error": str(e)}), 500

if __name__ == '__main__':
    with app.app_context():
        db.create_all()
    app.run(debug=True)