import webview
import time
import urllib.request
import sys

def wait_for_server():
    print("[*] Checking backend server connection at localhost:8000...")
    max_retries = 5
    for _ in range(max_retries):
        try:
            urllib.request.urlopen("http://localhost:8000")
            print("[+] Server located! Launching window...")
            return True
        except Exception:
            time.sleep(1)
    
    print("[-] Server not found! Make sure main.py is running.")
    return False
            
if __name__ == '__main__':
    if wait_for_server():
        window = webview.create_window(
            'Antigravity Secure Chat', 
            'http://localhost:8000/',
            width=900,
            height=650,
            min_size=(400, 500)
        )
        webview.start()
    else:
        sys.exit(1)
