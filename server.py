import socket
import threading
import json
import sqlite3
import hashlib
import os
import struct

HOST = '0.0.0.0'
PORT = 12345

# Active users mapping: {username: {"socket": conn, "public_key": pem_string}}
active_clients = {}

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

def hash_password(password: str, salt: bytes = None):
    if salt is None:
        salt = os.urandom(16)
    pwd_hash = hashlib.pbkdf2_hmac('sha256', password.encode('utf-8'), salt, 100000)
    return pwd_hash, salt

def recvall(sock, n):
    """Helper function to receive exactly n bytes or return None if EOF is hit"""
    data = bytearray()
    while len(data) < n:
        try:
            packet = sock.recv(n - len(data))
            if not packet:
                return None
            data.extend(packet)
        except OSError:
            return None
    return data

def send_msg(sock, msg_dict):
    """Helper function to send JSON dictionary with length prefix"""
    try:
        msg_bytes = json.dumps(msg_dict).encode('utf-8')
        msg_len = struct.pack('!I', len(msg_bytes))
        sock.sendall(msg_len + msg_bytes)
    except OSError:
        pass

def handle_client(conn, addr):
    print(f"[+] New connection from {addr}")
    current_user = None

    try:
        while True:
            # First 4 bytes are message length
            raw_msglen = recvall(conn, 4)
            if not raw_msglen:
                break
            msglen = struct.unpack('!I', raw_msglen)[0]
            
            # Receive full delimited message
            data = recvall(conn, msglen)
            if not data:
                break
            
            req = json.loads(data.decode('utf-8'))
            action = req.get("action")

            if action == "REGISTER":
                username = req.get("username")
                password = req.get("password")
                
                db = sqlite3.connect('users.db')
                c = db.cursor()
                c.execute('SELECT username FROM users WHERE username = ?', (username,))
                if c.fetchone():
                    send_msg(conn, {"action": "REGISTER_FAIL", "error": "Username already taken"})
                else:
                    pwd_hash, salt = hash_password(password)
                    c.execute('INSERT INTO users (username, password_hash, salt) VALUES (?, ?, ?)', (username, pwd_hash, salt))
                    db.commit()
                    print(f"[*] Registered user: {username}")
                    send_msg(conn, {"action": "REGISTER_SUCCESS"})
                db.close()

            elif action == "LOGIN":
                username = req.get("username")
                password = req.get("password")
                
                db = sqlite3.connect('users.db')
                c = db.cursor()
                c.execute('SELECT password_hash, salt FROM users WHERE username = ?', (username,))
                row = c.fetchone()
                db.close()

                if row:
                    stored_hash, salt = row
                    calc_hash, _ = hash_password(password, salt)
                    if calc_hash == stored_hash:
                        current_user = username
                        # Log off existing connection if present
                        if username in active_clients:
                            try:
                                send_msg(active_clients[username]["socket"], {"action": "DISCONNECT", "reason": "Logged in from another location"})
                                active_clients[username]["socket"].close()
                            except: pass
                        
                        # Store the public RSA key of the client
                        active_clients[username] = {"socket": conn, "public_key": req.get("public_key")}
                        
                        send_msg(conn, {"action": "LOGIN_SUCCESS"})
                        print(f"[*] User {username} logged in. Active clients: {list(active_clients.keys())}")
                        broadcast_user_list()
                    else:
                        send_msg(conn, {"action": "LOGIN_FAIL", "error": "Invalid credentials"})
                else:
                    send_msg(conn, {"action": "LOGIN_FAIL", "error": "User not found"})

            elif action == "GET_USERS":
                users = [u for u in active_clients.keys() if u != current_user]
                send_msg(conn, {"action": "USER_LIST", "users": users})
            
            elif action == "GET_PUBLIC_KEY":
                target = req.get("target")
                if target in active_clients:
                    pub_key = active_clients[target].get("public_key")
                    send_msg(conn, {"action": "PUBLIC_KEY", "target": target, "public_key": pub_key})
                else:
                    send_msg(conn, {"action": "ERROR", "message": f"User {target} is not online"})
            
            elif action == "SEND_MESSAGE":
                recipient = req.get("recipient")
                # ciphertext is expected to be a base64 encoded string
                ciphertext = req.get("ciphertext")
                encrypted_aes_key = req.get("encrypted_aes_key") # For key exchange logic
                
                if recipient in active_clients:
                    rec_conn = active_clients[recipient]["socket"]
                    forward_msg = {
                        "action": "RECEIVE_MESSAGE", 
                        "sender": current_user, 
                        "ciphertext": ciphertext,
                        "encrypted_aes_key": encrypted_aes_key
                    }
                    send_msg(rec_conn, forward_msg)
                else:
                    send_msg(conn, {"action": "ERROR", "message": "User is offline"})
                    
    except Exception as e:
        print(f"[-] Error handling client {addr}: {e}")
    finally:
        if current_user and current_user in active_clients:
            if active_clients[current_user]["socket"] == conn: # Ensure we don't delete re-logged connections
                del active_clients[current_user]
                print(f"[*] User {current_user} disconnected")
                broadcast_user_list()
        conn.close()

def broadcast_user_list():
    msg = {"action": "USER_LIST"}
    for user, info in active_clients.items():
        # Exclude self from the list
        others = [u for u in active_clients.keys() if u != user]
        msg["users"] = others
        try:
            send_msg(info["socket"], msg)
        except OSError:
            pass

def start_server():
    init_db()
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.bind((HOST, PORT))
    server.listen()
    print(f"[*] Server listening on {HOST}:{PORT}")

    try:
        while True:
            client_sock, addr = server.accept()
            thread = threading.Thread(target=handle_client, args=(client_sock, addr))
            thread.daemon = True
            thread.start()
    except KeyboardInterrupt:
        print("\n[*] Shutting down server")
    finally:
        server.close()

if __name__ == "__main__":
    start_server()
