# Antigravity Secure Web Chat 🌍

A modern, real-time secure messaging application built locally with Python (FastAPI/WebSockets) and a pure HTML/JS frontend using the Web Crypto API. This chat uses End-to-End Encryption (E2EE) to ensure that only the sender and the recipient can read the messages. 

## Features
- **End-to-End Encryption**: 
  - All crypto runs natively in your browser leveraging `window.crypto.subtle`.
  - RSA (2048-bit) for initial public/private key exchange.
  - AES-GCM (256-bit) for authentic, high-speed message encryption.
- **Modern Instagram-Inspired UI**: A sleek dark theme with smooth sidebars, dynamic avatars, red aesthetic pops, and crisp chat bubbles natively in any web browser.
- **Blind Routing Server**: The Python backend server (`main.py`) only receives encrypted ciphertexts, it cannot read any of your conversations.

## Installation

Make sure you have Python 3.10+ installed.

```bash
# Navigate to the project directory
cd SECURE_CHAT

# Install dependencies (FastAPI, Uvicorn, Websockets)
pip install -r requirements.txt
```

## Usage

1. **Start the Web Server Backend:**
   ```bash
   python main.py
   ```
   *The server binds to `0.0.0.0:8000` by default. Leave this process running.*

2. **Open the App:**
   Open a modern Web Browser (Chrome, Firefox, Safari) and go to:
   [http://localhost:8000](http://localhost:8000)

3. **Register & Chat:**
   - Click **Create Account** to register a new user.
   - Login. You'll see your profile picture in the sidebar.
   - Open up another incognito tab or another browser (like Edge) and navigate to `localhost:8000` to create a *second* user.
   - Choose their name in the sidebar, wait a split second for the encryption locks to establish, and chat away securely!
