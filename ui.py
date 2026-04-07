import customtkinter as ctk
import tkinter.messagebox as messagebox
from datetime import datetime
from client import ChatClient
import threading

# Aesthetics configuration
ctk.set_appearance_mode("dark")
ctk.set_default_color_theme("blue")

class SecureChatApp(ctk.CTk):
    def __init__(self):
        super().__init__()
        
        self.title("Secure Chat (End-to-End Encrypted)")
        self.geometry("900x650")
        
        # Instantiate client backend
        self.client = ChatClient('127.0.0.1', 12345)
        
        # Bind callbacks
        self.client.on_login_success = self.handle_login_success
        self.client.on_login_fail = self.handle_login_fail
        self.client.on_register_success = self.handle_register_success
        self.client.on_register_fail = self.handle_register_fail
        self.client.on_user_list = self.handle_user_list
        self.client.on_message_received = self.handle_message_received
        self.client.on_public_key_received = self.handle_public_key_received
        self.client.on_disconnected = self.handle_disconnect
        
        self.current_chat_target = None
        self.public_keys = {} # target_username: pem public key
        self.chat_histories = {} # target: list of messages [(sender, message, timestamp)]
        self.users = []
        
        # Connect to server
        if not self.client.connect():
            messagebox.showerror("Connection Error", "Cannot connect to server. Ensure server.py is running.")
            self.destroy()
            import sys
            sys.exit(1)

        self.show_auth_screen()

    # --- UI Rendering logic --- #
    def show_auth_screen(self):
        # Clear existing widgets
        for widget in self.winfo_children():
            widget.destroy()
            
        self.auth_frame = ctk.CTkFrame(self, width=400, corner_radius=15)
        self.auth_frame.place(relx=0.5, rely=0.5, anchor="center")

        self.label = ctk.CTkLabel(master=self.auth_frame, text="Antigravity Secure Chat", font=("Outfit", 26, "bold"))
        self.label.pack(pady=(30, 20), padx=30)

        self.entry_username = ctk.CTkEntry(master=self.auth_frame, placeholder_text="Username", width=250, height=40)
        self.entry_username.pack(pady=12, padx=30)

        self.entry_password = ctk.CTkEntry(master=self.auth_frame, placeholder_text="Password", show="*", width=250, height=40)
        self.entry_password.pack(pady=12, padx=30)

        self.btn_login = ctk.CTkButton(master=self.auth_frame, text="Secure Login", command=self.do_login, width=250, height=40, font=("Inter", 14, "bold"))
        self.btn_login.pack(pady=(20, 10), padx=30)
        
        self.btn_register = ctk.CTkButton(master=self.auth_frame, text="Create Account", command=self.do_register, fg_color="transparent", border_width=1, width=250, height=40)
        self.btn_register.pack(pady=(0, 30), padx=30)

    def show_main_screen(self):
        for widget in self.winfo_children():
            widget.destroy()

        self.grid_rowconfigure(0, weight=1)
        self.grid_columnconfigure(1, weight=1)

        # 1. Sidebar (Users)
        self.sidebar = ctk.CTkFrame(self, width=240, corner_radius=0)
        self.sidebar.grid(row=0, column=0, sticky="nsew")
        self.sidebar.grid_rowconfigure(1, weight=1)

        self.sidebar_label = ctk.CTkLabel(self.sidebar, text="Active Users", font=("Outfit", 20, "bold"))
        self.sidebar_label.grid(row=0, column=0, padx=20, pady=20, sticky="w")
        
        self.user_listbox_frame = ctk.CTkScrollableFrame(self.sidebar, fg_color="transparent")
        self.user_listbox_frame.grid(row=1, column=0, sticky="nsew", padx=10, pady=(0, 10))

        # 2. Main Chat Area
        self.chat_area = ctk.CTkFrame(self, corner_radius=0, fg_color=self.cget("bg"))
        self.chat_area.grid(row=0, column=1, sticky="nsew")
        self.chat_area.grid_rowconfigure(0, weight=1)
        self.chat_area.grid_columnconfigure(0, weight=1)

        self.chat_display = ctk.CTkScrollableFrame(self.chat_area)
        self.chat_display.grid(row=0, column=0, sticky="nsew", padx=20, pady=(20, 10))

        # Placeholder label when no user is selected
        self.current_chat_label = ctk.CTkLabel(self.chat_display, text="Select a user to chat.\nAll messages are End-to-End Encrypted.", text_color="gray", font=("Inter", 16))
        self.current_chat_label.pack(expand=True)

        # 3. Input Area
        self.input_area = ctk.CTkFrame(self.chat_area, height=60, fg_color="transparent")
        self.input_area.grid(row=1, column=0, sticky="ew", padx=20, pady=(0, 20))
        self.input_area.grid_columnconfigure(0, weight=1)

        self.msg_entry = ctk.CTkEntry(self.input_area, placeholder_text="Type a secure message...", height=45, font=("Inter", 14), corner_radius=15)
        self.msg_entry.grid(row=0, column=0, sticky="ew", padx=(0, 10))
        self.msg_entry.bind("<Return>", lambda event: self.send_message())

        self.send_btn = ctk.CTkButton(self.input_area, text="Send", width=80, height=45, command=self.send_message, font=("Inter", 14, "bold"), corner_radius=15)
        self.send_btn.grid(row=0, column=1)
        
        # Disabled initially
        self.msg_entry.configure(state="disabled")
        self.send_btn.configure(state="disabled")

    def update_user_list_ui(self):
        for widget in self.user_listbox_frame.winfo_children():
            widget.destroy()
            
        for user in self.users:
            btn = ctk.CTkButton(self.user_listbox_frame, text=user, fg_color="transparent", 
                                text_color=("gray10", "gray90"), hover_color=("gray70", "gray30"),
                                anchor="w", font=("Inter", 14), command=lambda u=user: self.select_user(u))
            btn.pack(pady=4, padx=5, fill="x")

    def refresh_chat_display(self):
        if not self.current_chat_target:
            return
            
        for widget in self.chat_display.winfo_children():
            widget.destroy()
            
        history = self.chat_histories.get(self.current_chat_target, [])
        for sender, msg, time in history:
            is_me = sender == "me"
            
            # Container for the bubble to allow right/left alignment
            frame = ctk.CTkFrame(self.chat_display, fg_color="transparent")
            frame.pack(fill="x", pady=8, padx=5)
            
            bubble_color = "#1f538d" if is_me else "#3b3b3b" # Default blue vs Dark gray
            
            bubble = ctk.CTkFrame(frame, corner_radius=15, fg_color=bubble_color)
            if is_me:
                bubble.pack(side="right", padx=10)
            else:
                bubble.pack(side="left", padx=10)
                
            msg_label = ctk.CTkLabel(bubble, text=msg, wraplength=450, justify="left", font=("Inter", 14))
            msg_label.pack(padx=15, pady=(10, 5))
            
            time_label = ctk.CTkLabel(bubble, text=time, text_color="gray70", font=("Inter", 10))
            time_label.pack(side="right" if is_me else "left", padx=15, pady=(0, 6))

    # --- UI Event Handlers --- #
    def select_user(self, user):
        self.current_chat_target = user
        
        # Request their public key immediately upon selection
        if user not in self.public_keys:
            self.client.request_public_key(user)
        
        self.msg_entry.configure(state="normal")
        self.send_btn.configure(state="normal")
        self.sidebar_label.configure(text=f"Chat: {user}")
        self.refresh_chat_display()

    def do_login(self):
        username = self.entry_username.get().strip()
        pwd = self.entry_password.get()
        if username and pwd:
            self.client.login(username, pwd)

    def do_register(self):
        username = self.entry_username.get().strip()
        pwd = self.entry_password.get()
        if username and pwd:
            self.client.register(username, pwd)

    def send_message(self):
        if not self.current_chat_target:
            return
            
        msg = self.msg_entry.get().strip()
        if not msg:
            return
            
        if self.current_chat_target not in self.public_keys:
            messagebox.showwarning("Wait", "Fetching RSA public key...")
            self.client.request_public_key(self.current_chat_target)
            return

        target_pub_key = self.public_keys[self.current_chat_target]
        success = self.client.send_secure_message(self.current_chat_target, msg, target_pub_key)
        
        if success:
            self.msg_entry.delete(0, 'end')
            if self.current_chat_target not in self.chat_histories:
                self.chat_histories[self.current_chat_target] = []
            
            timestamp = datetime.now().strftime("%I:%M %p")
            self.chat_histories[self.current_chat_target].append(("me", msg, timestamp))
            self.refresh_chat_display()

    # --- Backend Callbacks --- #
    def handle_login_success(self):
        self.after(0, self.show_main_screen)

    def handle_login_fail(self, error):
        self.after(0, lambda: messagebox.showerror("Login Failed", error))

    def handle_register_success(self):
        self.after(0, lambda: messagebox.showinfo("Registration", "Account created securely. You can now login."))

    def handle_register_fail(self, error):
        self.after(0, lambda: messagebox.showerror("Registration Failed", error))

    def handle_user_list(self, users):
        self.users = users
        self.after(0, self.update_user_list_ui)

    def handle_public_key_received(self, target, public_key_pem):
        self.public_keys[target] = public_key_pem

    def handle_message_received(self, sender, plaintext):
        if sender not in self.chat_histories:
            self.chat_histories[sender] = []
            
        timestamp = datetime.now().strftime("%I:%M %p")
        self.chat_histories[sender].append((sender, plaintext, timestamp))
        self.after(0, self.refresh_chat_display)

    def handle_disconnect(self, reason):
        self.after(0, lambda: messagebox.showwarning("Connection Lost", reason))
        self.after(0, self.destroy)


if __name__ == "__main__":
    app = SecureChatApp()
    app.mainloop()
