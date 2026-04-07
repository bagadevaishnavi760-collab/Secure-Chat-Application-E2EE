import os
import json
import sqlite3
import hashlib
import socketio
from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse

# --- SERVER ARCHITECTURE (OSI LAYER 7: APPLICATION) ---
# This server acts as a central hub (Client-Server Architecture) for routing 
# encrypted messages between clients. It does not possess the keys to decrypt
# the payloads, ensuring End-to-End Encryption (E2EE).

# --- TRANSPORT LAYER (OSI LAYER 4: TRANSPORT / LAYER 5: SESSION) ---
# We are using Socket.IO (built on top of WebSockets) to maintain 
# persistent, bi-directional, real-time communication sessions.
sio = socketio.AsyncServer(async_mode='asgi', cors_allowed_origins='*')
fastapi_app = FastAPI(title="Secure Network Chat")
app = socketio.ASGIApp(sio, fastapi_app)

os.makedirs("static", exist_ok=True)
fastapi_app.mount("/static", StaticFiles(directory="static"), name="static")

@fastapi_app.get("/")
async def root():
    return FileResponse('static/index.html')

@fastapi_app.get("/importance")
async def importance():
    return FileResponse('static/importance.html')

@fastapi_app.get("/osi")
async def osi_mapping():
    return FileResponse('static/osi_mapping.html')

@fastapi_app.get("/transport")
async def transport_analysis():
    return FileResponse('static/transport_analysis.html')

@fastapi_app.get("/ws-http")
async def ws_http():
    return FileResponse('static/ws_http_analysis.html')

def init_db():
    conn = sqlite3.connect('users.db')
    c = conn.cursor()
    c.execute('''
        CREATE TABLE IF NOT EXISTS users (
            username TEXT PRIMARY KEY,
            password_hash BLOB,
            salt BLOB
        )
    ''')
    conn.commit()
    conn.close()

init_db()

def hash_password(password: str, salt: bytes = None):
    if salt is None:
        salt = os.urandom(16)
    pwd_hash = hashlib.pbkdf2_hmac('sha256', password.encode('utf-8'), salt, 100000)
    return pwd_hash, salt

# Mapping: sid -> username and username -> sid/public_key
sid_to_user = {}
active_users = {} # username -> {sid, public_key}

async def broadcast_user_list():
    db = sqlite3.connect('users.db')
    c = db.cursor()
    c.execute('SELECT username FROM users')
    all_users = [row[0] for row in c.fetchall()]
    db.close()
    
    users_payload = []
    for u in all_users:
        users_payload.append({
            "username": u,
            "online": u in active_users
        })
    
    # Broadcast to all connected clients (OSI Layer 7: Application Layer Event)
    for username, info in active_users.items():
        others = [u for u in users_payload if u["username"] != username]
        await sio.emit('USER_LIST', {"users": others}, to=info['sid'])

@sio.event
async def connect(sid, environ):
    print(f"[*] New Session (OSI L5): {sid}")

@sio.event
async def disconnect(sid):
    if sid in sid_to_user:
        username = sid_to_user[sid]
        print(f"[*] User {username} disconnected (L5 Session End)")
        if username in active_users:
            del active_users[username]
        del sid_to_user[sid]
        await broadcast_user_list()

@sio.on('REGISTER')
async def handle_register(sid, data):
    username = data.get("username")
    password = data.get("password")
    
    db = sqlite3.connect('users.db')
    c = db.cursor()
    c.execute('SELECT username FROM users WHERE username = ?', (username,))
    if c.fetchone():
        await sio.emit('REGISTER_FAIL', {"error": "Username taken"}, to=sid)
    else:
        pwd_hash, salt = hash_password(password)
        c.execute('INSERT INTO users (username, password_hash, salt) VALUES (?, ?, ?)', (username, pwd_hash, salt))
        db.commit()
        await sio.emit('REGISTER_SUCCESS', {}, to=sid)
    db.close()

@sio.on('LOGIN')
async def handle_login(sid, data):
    username = data.get("username")
    password = data.get("password")
    public_key = data.get("public_key")
    
    db = sqlite3.connect('users.db')
    c = db.cursor()
    c.execute('SELECT password_hash, salt FROM users WHERE username = ?', (username,))
    row = c.fetchone()
    db.close()
    
    if row:
        stored_hash, salt = row
        calc_hash, _ = hash_password(password, salt)
        if calc_hash == stored_hash:
            # Handle duplicate logins
            if username in active_users:
                old_sid = active_users[username]['sid']
                await sio.emit('DISCONNECT', {"reason": "Logged in elsewhere"}, to=old_sid)
                await sio.disconnect(old_sid)
            
            sid_to_user[sid] = username
            active_users[username] = {"sid": sid, "public_key": public_key}
            await sio.emit('LOGIN_SUCCESS', {"username": username}, to=sid)
            await broadcast_user_list()
            print(f"[*] User {username} logged in (L7 Application Authenticated)")
        else:
            await sio.emit('LOGIN_FAIL', {"error": "Invalid credentials"}, to=sid)
    else:
        await sio.emit('LOGIN_FAIL', {"error": "User not found"}, to=sid)

@sio.on('GET_PUBLIC_KEY')
async def handle_get_pubkey(sid, data):
    target = data.get("target")
    if target in active_users:
        pub_key = active_users[target]["public_key"]
        await sio.emit('PUBLIC_KEY', {"target": target, "public_key": pub_key}, to=sid)
    else:
        await sio.emit('ERROR', {"message": f"User {target} is offline"}, to=sid)

@sio.on('SEND_MESSAGE_PACKET')
async def handle_send_packet(sid, data):
    recipient = data.get("recipient")
    if recipient in active_users:
        rec_sid = active_users[recipient]["sid"]
        # Relay the chunk to the recipient (OSI Layer 4: Fragmented delivery)
        await sio.emit('RECEIVE_MESSAGE_PACKET', data, to=rec_sid)
    else:
        await sio.emit('ERROR', {"message": "Recipient offline"}, to=sid)

@sio.on('RETRANSMISSION_REQUEST')
async def handle_retransmit(sid, data):
    sender_name = data.get("sender")
    if sender_name in active_users:
        sender_sid = active_users[sender_name]["sid"]
        await sio.emit('RETRANSMIT_REQUIRED', {
            "msg_id": data.get("msg_id"),
            "target": data.get("recipient")
        }, to=sender_sid)

@sio.on('SEND_MESSAGE')
async def handle_send_message(sid, data):
    # --- NETWORK CONCEPT: PACKET FORWARDING ---
    recipient = data.get("recipient")
    msg_id = data.get("msg_id")
    sender = sid_to_user.get(sid)
    
    # Acknowledge receipt (Server acting as an Intermediate Node)
    await sio.emit('MESSAGE_DELIVERED', {
        "msg_id": msg_id,
        "recipient": recipient
    }, to=sid)

    if recipient in active_users:
        rec_sid = active_users[recipient]["sid"]
        # Forwarding the "Packet" (Encrypted Payload + Routing Info)
        await sio.emit('RECEIVE_MESSAGE', {
            "sender": sender,
            "msg_id": msg_id,
            "ciphertext": data.get("ciphertext"),
            "encrypted_aes_key": data.get("encrypted_aes_key"),
            "self_destruct": data.get("self_destruct", False),
            "checksum": data.get("checksum"),  # Error detection bit
            "timestamp": data.get("timestamp")
        }, to=rec_sid)
    else:
        await sio.emit('ERROR', {"message": "User offline"}, to=sid)

@sio.on('MARK_SEEN')
async def handle_mark_seen(sid, data):
    sender = data.get("sender")
    msg_id = data.get("msg_id")
    curr_user = sid_to_user.get(sid)
    
    if sender in active_users:
        sender_sid = active_users[sender]["sid"]
        await sio.emit('MESSAGE_SEEN', {
            "msg_id": msg_id,
            "recipient": curr_user
        }, to=sender_sid)

@sio.on('TYPING_START')
async def handle_typing_start(sid, data):
    recipient = data.get("recipient")
    sender = sid_to_user.get(sid)
    if recipient in active_users:
        await sio.emit('TYPING_START', {"sender": sender}, to=active_users[recipient]["sid"])

@sio.on('TYPING_STOP')
async def handle_typing_stop(sid, data):
    recipient = data.get("recipient")
    sender = sid_to_user.get(sid)
    if recipient in active_users:
        await sio.emit('TYPING_STOP', {"sender": sender}, to=active_users[recipient]["sid"])

if __name__ == "__main__":
    import uvicorn
    # Important: Run the 'app' (ASGIApp) which wraps the FastAPI and Socket.io instances
    uvicorn.run("main:app", host="0.0.0.0", port=8000, reload=True)
