import os
import sys
import json
import base64
import hashlib
import socket
import threading
import time
import math
import struct
import tkinter as tk
from tkinter import ttk, messagebox, scrolledtext

# Cryptography imports
try:
    from cryptography.hazmat.primitives.asymmetric import rsa, padding
    from cryptography.hazmat.primitives import serialization, hashes
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    from cryptography.hazmat.primitives import padding as sym_padding
except ImportError:
    print("Cryptography library not found. Please install it using 'pip install cryptography'.")
    sys.exit(1)

# PyAudio imports (with optional fallback)
PYAUDIO_AVAILABLE = False
try:
    import pyaudio
    PYAUDIO_AVAILABLE = True
except ImportError:
    pass

# Mock Audio Helper (if PyAudio fails or no devices are found)
class AudioHelper:
    def __init__(self, sample_rate=16000, channels=1):
        self.sample_rate = sample_rate
        self.channels = channels
        self.format = pyaudio.paInt16 if PYAUDIO_AVAILABLE else None
        self.p = pyaudio.PyAudio() if PYAUDIO_AVAILABLE else None

    def record(self, duration=3, progress_callback=None):
        if not PYAUDIO_AVAILABLE or not self.p:
            return self.generate_mock_audio(duration, progress_callback)
        
        try:
            stream = self.p.open(
                format=self.format,
                channels=self.channels,
                rate=self.sample_rate,
                input=True,
                frames_per_buffer=1024
            )
            frames = []
            steps = int(self.sample_rate / 1024 * duration)
            for i in range(steps):
                data = stream.read(1024, exception_on_overflow=False)
                frames.append(data)
                if progress_callback:
                    progress_callback(i / steps)
            stream.stop_stream()
            stream.close()
            return b"".join(frames)
        except Exception as e:
            # Fallback to simulated audio if hardware fails
            if progress_callback:
                progress_callback(1.0)
            return self.generate_mock_audio(duration)

    def play(self, audio_data, progress_callback=None):
        if not PYAUDIO_AVAILABLE or not self.p:
            self.mock_play(audio_data, progress_callback)
            return

        try:
            stream = self.p.open(
                format=self.format,
                channels=self.channels,
                rate=self.sample_rate,
                output=True
            )
            chunk_size = 1024
            total_len = len(audio_data)
            played = 0
            while played < total_len:
                chunk = audio_data[played:played + chunk_size]
                stream.write(chunk)
                played += len(chunk)
                if progress_callback:
                    progress_callback(played / total_len)
            stream.stop_stream()
            stream.close()
        except Exception as e:
            self.mock_play(audio_data, progress_callback)

    def generate_mock_audio(self, duration=3, progress_callback=None):
        # Generate a beautiful 440Hz + 880Hz synthesized wave to simulate speech
        audio_data = b""
        total_samples = int(self.sample_rate * duration)
        
        # Build in chunks to allow progress updates
        chunk_samples = 1024
        num_chunks = math.ceil(total_samples / chunk_samples)
        
        for chunk_idx in range(num_chunks):
            chunk_data = b""
            start_sample = chunk_idx * chunk_samples
            end_sample = min((chunk_idx + 1) * chunk_samples, total_samples)
            
            for i in range(start_sample, end_sample):
                t = i / self.sample_rate
                # Dual tone sine wave with envelope
                envelope = math.exp(-3 * t / duration)  # fading out
                val1 = math.sin(2 * math.pi * 350 * t)
                val2 = 0.5 * math.sin(2 * math.pi * 700 * t)
                val = int(16384 * (val1 + val2) * envelope)
                chunk_data += struct.pack("<h", val)
                
            audio_data += chunk_data
            if progress_callback:
                progress_callback(chunk_idx / num_chunks)
            time.sleep(0.01) # Small delay to simulate real recording time
            
        return audio_data

    def mock_play(self, audio_data, progress_callback=None):
        # Simulation of audio playing delay
        duration = len(audio_data) / (self.sample_rate * 2)  # 16-bit mono is 2 bytes/sample
        steps = 30
        for i in range(steps):
            if progress_callback:
                progress_callback(i / steps)
            time.sleep(duration / steps)
        if progress_callback:
            progress_callback(1.0)


# Cryptography Core Class
class CryptoEngine:
    def __init__(self, id_string):
        self.id = id_string
        self.private_key = None
        self.public_key = None
        self.peer_public_key = None
        self.aes_key = None
        self.generate_rsa_keys()

    def generate_rsa_keys(self):
        self.private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=2048
        )
        self.public_key = self.private_key.public_key()

    def get_public_key_pem(self) -> bytes:
        return self.public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )

    def load_peer_public_key(self, pem_bytes: bytes):
        self.peer_public_key = serialization.load_pem_public_key(pem_bytes)

    # Step 2: Client signs ID with RSA/SHA-256
    def sign_id(self) -> bytes:
        return self.private_key.sign(
            self.id.encode('utf-8'),
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH
            ),
            hashes.SHA256()
        )

    # Step 2: Client verifies Peer ID Signature
    def verify_peer_id(self, peer_id: str, signature: bytes) -> bool:
        if not self.peer_public_key:
            return False
        try:
            self.peer_public_key.verify(
                signature,
                peer_id.encode('utf-8'),
                padding.PSS(
                    mgf=padding.MGF1(hashes.SHA256()),
                    salt_length=padding.PSS.MAX_LENGTH
                ),
                hashes.SHA256()
            )
            return True
        except Exception:
            return False

    # Step 2: Encrypt session key with Peer's RSA public key (OAEP + SHA-256)
    def encrypt_aes_key(self, aes_key: bytes) -> bytes:
        if not self.peer_public_key:
            raise ValueError("Peer public key not loaded")
        return self.peer_public_key.encrypt(
            aes_key,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None
            )
        )

    # Step 2 (Receiver): Decrypt AES key with own RSA private key
    def decrypt_aes_key(self, encrypted_key: bytes) -> bytes:
        return self.private_key.decrypt(
            encrypted_key,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None
            )
        )

    # Step 3: Encrypt audio message with AES-256 (CBC)
    def encrypt_audio(self, audio_data: bytes) -> tuple[bytes, bytes]:
        if not self.aes_key:
            raise ValueError("AES Session Key not established")
        
        # Generate random IV
        iv = os.urandom(16)
        
        # Padding
        padder = sym_padding.PKCS7(128).padder()
        padded_data = padder.update(audio_data) + padder.finalize()
        
        # Cipher
        cipher = Cipher(algorithms.AES(self.aes_key), modes.CBC(iv))
        encryptor = cipher.encryptor()
        ciphertext = encryptor.update(padded_data) + encryptor.finalize()
        
        return iv, ciphertext

    # Step 4 (Receiver): Decrypt audio
    def decrypt_audio(self, iv: bytes, ciphertext: bytes) -> bytes:
        if not self.aes_key:
            raise ValueError("AES Session Key not established")
        
        cipher = Cipher(algorithms.AES(self.aes_key), modes.CBC(iv))
        decryptor = cipher.decryptor()
        padded_data = decryptor.update(ciphertext) + decryptor.finalize()
        
        # Unpadding
        unpadder = sym_padding.PKCS7(128).unpadder()
        audio_data = unpadder.update(padded_data) + unpadder.finalize()
        
        return audio_data

    # Step 3: Hash = SHA-256(IV || ciphertext)
    @staticmethod
    def calculate_integrity_hash(iv: bytes, ciphertext: bytes) -> bytes:
        hasher = hashlib.sha256()
        hasher.update(iv + ciphertext)
        return hasher.digest()

    # Step 3: Sign hash using RSA
    def sign_hash(self, hash_digest: bytes) -> bytes:
        return self.private_key.sign(
            hash_digest,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH
            ),
            hashes.SHA256()
        )

    # Step 4 (Receiver): Verify signature
    def verify_hash_signature(self, hash_digest: bytes, signature: bytes) -> bool:
        if not self.peer_public_key:
            return False
        try:
            self.peer_public_key.verify(
                signature,
                hash_digest,
                padding.PSS(
                    mgf=padding.MGF1(hashes.SHA256()),
                    salt_length=padding.PSS.MAX_LENGTH
                ),
                hashes.SHA256()
            )
            return True
        except Exception:
            return False


# Socket messaging wrappers
def send_msg(sock, data: bytes):
    msg = struct.pack('>I', len(data)) + data
    sock.sendall(msg)

def recv_msg(sock) -> bytes:
    raw_msglen = recv_all(sock, 4)
    if not raw_msglen:
        return None
    msglen = struct.unpack('>I', raw_msglen)[0]
    return recv_all(sock, msglen)

def recv_all(sock, n) -> bytes:
    data = bytearray()
    while len(data) < n:
        packet = sock.recv(n - len(data))
        if not packet:
            return None
        data.extend(packet)
    return bytes(data)


# Main Application Class
class VoiceChatApp(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("Ứng dụng bảo mật tin nhắn âm thanh (AES-256 & RSA-2048)")
        self.geometry("980x720")
        self.configure(bg="#0f172a")

        # Set minimal styling
        self.style = ttk.Style()
        self.style.theme_use('clam')
        self.style.configure('.', background='#0f172a', foreground='#cbd5e1')
        self.style.configure('TFrame', background='#0f172a')
        self.style.configure('TLabel', background='#0f172a', foreground='#cbd5e1')
        
        # Audio helper
        self.audio_helper = AudioHelper()
        self.recorded_audio = None
        self.decrypted_audio = None
        
        # Connection status variables
        self.is_connected = False
        self.server_thread = None
        self.server_socket = None
        self.active_conn = None
        self.peer_name = ""
        self.my_name = "Peer_A"
        
        # Crypto
        self.crypto = CryptoEngine(self.my_name)

        # Setup Widgets
        self.build_ui()

    def safe_gui(self, func, *args, **kwargs):
        self.after(0, lambda: func(*args, **kwargs))

    def safe_config(self, widget, **kwargs):
        self.after(0, lambda: widget.config(**kwargs))
        
        # Auto-initialize and start local loopback server or network state
        self.log("INFO", "Hệ thống sẵn sàng. Khóa RSA-2048 cá nhân đã được tạo thành công.")
        self.log("INFO", f"ID của bạn: {self.my_name}")
        self.log_key_details()

    def build_ui(self):
        # Header Panel
        header = tk.Frame(self, bg="#1e293b", height=70)
        header.pack(fill="x", side="top", padx=10, pady=10)
        header.pack_propagate(False)

        lbl_title = tk.Label(
            header, 
            text="AN TOÀN THÔNG TIN - MÃ HÓA TIN NHẮN ÂM THANH P2P",
            font=("Segoe UI", 16, "bold"), 
            fg="#f8fafc", 
            bg="#1e293b"
        )
        lbl_title.pack(side="left", padx=15, pady=15)
        
        self.status_light = tk.Canvas(header, width=15, height=15, bg="#1e293b", highlightthickness=0)
        self.status_light.pack(side="right", padx=15)
        self.draw_status_light("red")

        self.lbl_status = tk.Label(
            header,
            text="Chưa kết nối",
            font=("Segoe UI", 11, "bold"),
            fg="#ef4444",
            bg="#1e293b"
        )
        self.lbl_status.pack(side="right", padx=5)

        # Main Workspace Split Pane
        paned = tk.PanedWindow(self, orient="horizontal", bg="#0f172a", bd=0, sashwidth=4)
        paned.pack(fill="both", expand=True, padx=10, pady=5)

        # Left Column: Configuration & Controls
        left_panel = tk.Frame(paned, bg="#0f172a")
        paned.add(left_panel, width=420)

        # Right Column: Visual Logs & Crypto Visualizer
        right_panel = tk.Frame(paned, bg="#0f172a")
        paned.add(right_panel)

        # Setup Left Panel Sections
        self.build_setup_card(left_panel)
        self.build_audio_card(left_panel)
        self.build_simulation_card(left_panel)

        # Setup Right Panel Sections
        self.build_log_panel(right_panel)

    def draw_status_light(self, color):
        self.status_light.delete("all")
        self.status_light.create_oval(2, 2, 13, 13, fill=color, outline="")

    def build_setup_card(self, parent):
        card = tk.LabelFrame(
            parent,
            text="1. CẤU HÌNH KẾT NỐI MẠNG TCP P2P",
            font=("Segoe UI", 10, "bold"),
            bg="#1e293b",
            fg="#38bdf8",
            padx=10,
            pady=10,
            bd=1,
            relief="solid"
        )
        card.pack(fill="x", pady=5)

        # Identity Config
        tk.Label(card, text="Tên / ID của bạn:", font=("Segoe UI", 9), bg="#1e293b").grid(row=0, column=0, sticky="w", pady=4)
        self.ent_my_name = tk.Entry(card, bg="#334155", fg="white", insertbackground="white", bd=0, highlightthickness=1)
        self.ent_my_name.insert(0, self.my_name)
        self.ent_my_name.grid(row=0, column=1, sticky="ew", padx=5, pady=4)
        self.ent_my_name.bind("<FocusOut>", self.update_my_name)

        # Listen Port Configuration
        tk.Label(card, text="Cổng lắng nghe (Local Port):", font=("Segoe UI", 9), bg="#1e293b").grid(row=1, column=0, sticky="w", pady=4)
        self.ent_listen_port = tk.Entry(card, bg="#334155", fg="white", insertbackground="white", bd=0, highlightthickness=1)
        self.ent_listen_port.insert(0, "50002")
        self.ent_listen_port.grid(row=1, column=1, sticky="ew", padx=5, pady=4)

        # Remote Port Configuration
        tk.Label(card, text="IP & Cổng Peer (Remote IP:Port):", font=("Segoe UI", 9), bg="#1e293b").grid(row=2, column=0, sticky="w", pady=4)
        
        peer_frame = tk.Frame(card, bg="#1e293b")
        peer_frame.grid(row=2, column=1, sticky="ew", padx=5, pady=4)
        
        self.ent_peer_ip = tk.Entry(peer_frame, bg="#334155", fg="white", insertbackground="white", bd=0, highlightthickness=1, width=12)
        self.ent_peer_ip.insert(0, "127.0.0.1")
        self.ent_peer_ip.pack(side="left", fill="x", expand=True, padx=(0,2))
        
        self.ent_peer_port = tk.Entry(peer_frame, bg="#334155", fg="white", insertbackground="white", bd=0, highlightthickness=1, width=6)
        self.ent_peer_port.insert(0, "50003")
        self.ent_peer_port.pack(side="left", padx=(2,0))

        card.grid_columnconfigure(1, weight=1)

        # Action Buttons
        btn_frame = tk.Frame(card, bg="#1e293b")
        btn_frame.grid(row=3, column=0, columnspan=2, pady=10, sticky="ew")

        self.btn_listen = tk.Button(
            btn_frame,
            text="Khởi động Server",
            command=self.toggle_listen,
            bg="#4f46e5",
            fg="white",
            relief="flat",
            activebackground="#4338ca",
            activeforeground="white",
            font=("Segoe UI", 9, "bold"),
            padx=10,
            cursor="hand2"
        )
        self.btn_listen.pack(side="left", fill="x", expand=True, padx=2)

        self.btn_connect = tk.Button(
            btn_frame,
            text="Kết nối tới Peer",
            command=self.connect_to_peer,
            bg="#0d9488",
            fg="white",
            relief="flat",
            activebackground="#0f766e",
            activeforeground="white",
            font=("Segoe UI", 9, "bold"),
            padx=10,
            cursor="hand2"
        )
        self.btn_connect.pack(side="left", fill="x", expand=True, padx=2)

    def build_audio_card(self, parent):
        card = tk.LabelFrame(
            parent,
            text="2. XỬ LÝ TIN NHẮN ÂM THANH LOCAL",
            font=("Segoe UI", 10, "bold"),
            bg="#1e293b",
            fg="#38bdf8",
            padx=10,
            pady=10,
            bd=1,
            relief="solid"
        )
        card.pack(fill="x", pady=5)

        # Recording Status
        self.lbl_record_status = tk.Label(card, text="Chưa có tin nhắn âm thanh nào.", font=("Segoe UI", 9, "italic"), bg="#1e293b", fg="#94a3b8")
        self.lbl_record_status.pack(pady=4)

        # Progress Bar
        self.progress_audio = ttk.Progressbar(card, orient="horizontal", mode="determinate")
        self.progress_audio.pack(fill="x", pady=6)

        # Buttons
        btn_frame = tk.Frame(card, bg="#1e293b")
        btn_frame.pack(fill="x", pady=5)

        self.btn_record = tk.Button(
            btn_frame,
            text="🎤 Ghi âm (3 giây)",
            command=self.record_audio,
            bg="#dc2626",
            fg="white",
            relief="flat",
            activebackground="#b91c1c",
            activeforeground="white",
            font=("Segoe UI", 9, "bold"),
            padx=8,
            cursor="hand2"
        )
        self.btn_record.pack(side="left", fill="x", expand=True, padx=2)

        self.btn_play_recorded = tk.Button(
            btn_frame,
            text="▶ Phát thử",
            command=self.play_recorded,
            bg="#2563eb",
            fg="white",
            relief="flat",
            activebackground="#1d4ed8",
            activeforeground="white",
            font=("Segoe UI", 9, "bold"),
            padx=8,
            state="disabled",
            cursor="hand2"
        )
        self.btn_play_recorded.pack(side="left", fill="x", expand=True, padx=2)

        self.btn_play_received = tk.Button(
            btn_frame,
            text="🔊 Phát tin nhắn nhận",
            command=self.play_received,
            bg="#10b981",
            fg="white",
            relief="flat",
            activebackground="#059669",
            activeforeground="white",
            font=("Segoe UI", 9, "bold"),
            padx=8,
            state="disabled",
            cursor="hand2"
        )
        self.btn_play_received.pack(side="left", fill="x", expand=True, padx=2)

        # Visual soundwave simulator canvas
        self.canvas_wave = tk.Canvas(card, height=45, bg="#0f172a", highlightthickness=0)
        self.canvas_wave.pack(fill="x", pady=6)
        self.draw_mock_wave()

    def build_simulation_card(self, parent):
        card = tk.LabelFrame(
            parent,
            text="3. CHẾ ĐỘ CHẠY THỬ MÔ PHỎNG",
            font=("Segoe UI", 10, "bold"),
            bg="#1e293b",
            fg="#38bdf8",
            padx=10,
            pady=10,
            bd=1,
            relief="solid"
        )
        card.pack(fill="x", pady=5)

        lbl_desc = tk.Label(
            card,
            text="Chạy toàn bộ luồng handshake, xác thực và mã hóa tin nhắn âm thanh cục bộ (không cần kết nối mạng).",
            font=("Segoe UI", 9),
            bg="#1e293b",
            wraplength=380,
            justify="left",
            fg="#cbd5e1"
        )
        lbl_desc.pack(fill="x", pady=5)

        self.btn_run_sim = tk.Button(
            card,
            text="⚡ Chạy mô phỏng toàn bộ quy trình",
            command=self.run_simulation,
            bg="#d97706",
            fg="white",
            relief="flat",
            activebackground="#b45309",
            activeforeground="white",
            font=("Segoe UI", 10, "bold"),
            pady=8,
            cursor="hand2"
        )
        self.btn_run_sim.pack(fill="x", pady=10)

        # Action send buttons if connected
        self.btn_send_voice = tk.Button(
            card,
            text="🔒 Mã hóa & Gửi âm thanh đã ghi",
            command=self.send_encrypted_audio,
            bg="#0d9488",
            fg="white",
            relief="flat",
            activebackground="#0f766e",
            activeforeground="white",
            font=("Segoe UI", 10, "bold"),
            pady=8,
            state="disabled",
            cursor="hand2"
        )
        self.btn_send_voice.pack(fill="x", pady=(0, 5))

    def build_log_panel(self, parent):
        card = tk.LabelFrame(
            parent,
            text="HỆ THỐNG LOG & CHI TIẾT MẬT MÃ",
            font=("Segoe UI", 10, "bold"),
            bg="#1e293b",
            fg="#38bdf8",
            padx=10,
            pady=10,
            bd=1,
            relief="solid"
        )
        card.pack(fill="both", expand=True)

        self.log_area = scrolledtext.ScrolledText(
            card,
            bg="#0b0f19",
            fg="#e2e8f0",
            font=("Consolas", 9),
            insertbackground="white",
            bd=0,
            highlightthickness=0
        )
        self.log_area.pack(fill="both", expand=True)

        # Setup Tag Styles for logs
        self.log_area.tag_configure("INFO", foreground="#38bdf8")
        self.log_area.tag_configure("SUCCESS", foreground="#34d399", font=("Consolas", 9, "bold"))
        self.log_area.tag_configure("ERROR", foreground="#f87171", font=("Consolas", 9, "bold"))
        self.log_area.tag_configure("WARNING", foreground="#fbbf24")
        self.log_area.tag_configure("CRYPTO", foreground="#c084fc")
        self.log_area.tag_configure("HEADER", foreground="#a78bfa", font=("Consolas", 10, "bold"))

    def draw_mock_wave(self, heights=None):
        self.canvas_wave.delete("all")
        w = 380
        h = 45
        if not heights:
            # Draw static flat line
            self.canvas_wave.create_line(0, h/2, w, h/2, fill="#334155", width=2)
            return

        # Draw active waveform
        num_bars = len(heights)
        bar_width = w / num_bars
        for i, val in enumerate(heights):
            bar_h = val * h * 0.9
            y0 = (h - bar_h) / 2
            y1 = y0 + bar_h
            x0 = i * bar_width + 1
            x1 = x0 + bar_width - 2
            self.canvas_wave.create_rectangle(x0, y0, x1, y1, fill="#6366f1", outline="")

    def log(self, tag, message):
        timestamp = time.strftime("[%H:%M:%S]")
        log_line = f"{timestamp} [{tag}] {message}\n"
        
        def do_log():
            self.log_area.configure(state='normal')
            self.log_area.insert("end", log_line, tag)
            self.log_area.see("end")
            self.log_area.configure(state='disabled')
            
        self.after(0, do_log)

    def update_my_name(self, event=None):
        name = self.ent_my_name.get().strip()
        if name:
            self.my_name = name
            self.crypto.id = name
            self.log("INFO", f"Đã cập nhật ID của bạn thành: {name}")

    def log_key_details(self):
        pem = self.crypto.get_public_key_pem().decode('utf-8')
        lines = pem.split('\n')
        truncated_pem = "\n  ".join(lines[:3]) + "\n  ...\n  " + "\n  ".join(lines[-3:])
        self.log("CRYPTO", f"Khóa công khai RSA-2048 PEM của bạn:\n  {truncated_pem}")

    # Audio logic runs in background threads
    def record_audio(self):
        self.btn_record.config(state="disabled")
        self.lbl_record_status.config(text="🎤 Đang ghi âm...", fg="#f87171")
        
        def run():
            # Waveform animation during recording
            anim_stop = False
            
            def animate():
                if anim_stop:
                    return
                # generate random heights for visual effect
                import random
                heights = [random.uniform(0.1, 0.9) for _ in range(30)]
                self.after(0, lambda: self.draw_mock_wave(heights))
                self.after(100, animate)

            animate()
            
            # Record
            def progress(p):
                self.after(0, lambda: self.progress_audio.configure(value=p * 100))

            audio = self.audio_helper.record(3, progress_callback=progress)
            
            anim_stop = True
            
            self.recorded_audio = audio
            self.safe_config(self.btn_record, state="normal")
            self.safe_config(self.btn_play_recorded, state="normal")
            if self.is_connected:
                self.safe_config(self.btn_send_voice, state="normal")
            
            self.safe_config(self.lbl_record_status, text="Đã ghi âm 3 giây. Sẵn sàng mã hóa.", fg="#34d399")
            self.after(0, self.draw_mock_wave)
            self.log("INFO", "Ghi âm kết thúc (Kích thước: {} bytes)".format(len(audio)))

        threading.Thread(target=run, daemon=True).start()

    def play_recorded(self):
        if not self.recorded_audio:
            return
        self.btn_play_recorded.config(state="disabled")
        self.btn_record.config(state="disabled")
        
        def run():
            anim_stop = False
            
            def animate():
                if anim_stop:
                    return
                import random
                heights = [random.uniform(0.05, 0.8) for _ in range(30)]
                self.after(0, lambda: self.draw_mock_wave(heights))
                self.after(100, animate)

            animate()

            def progress(p):
                self.after(0, lambda: self.progress_audio.configure(value=p * 100))

            self.audio_helper.play(self.recorded_audio, progress)
            
            anim_stop = True
            self.after(0, self.draw_mock_wave)
            
            self.safe_config(self.btn_play_recorded, state="normal")
            self.safe_config(self.btn_record, state="normal")
            self.log("INFO", "Đã phát xong file ghi âm.")

        threading.Thread(target=run, daemon=True).start()

    def play_received(self):
        if not self.decrypted_audio:
            return
        self.btn_play_received.config(state="disabled")
        
        def run():
            anim_stop = False
            
            def animate():
                if anim_stop:
                    return
                import random
                heights = [random.uniform(0.05, 0.85) for _ in range(30)]
                self.after(0, lambda: self.draw_mock_wave(heights))
                self.after(100, animate)

            animate()

            def progress(p):
                self.after(0, lambda: self.progress_audio.configure(value=p * 100))

            self.audio_helper.play(self.decrypted_audio, progress)
            
            anim_stop = True
            self.after(0, self.draw_mock_wave)
            
            self.safe_config(self.btn_play_received, state="normal")
            self.log("SUCCESS", "Đã phát xong tin nhắn âm thanh nhận được.")

        threading.Thread(target=run, daemon=True).start()

    # Network Connection Handling
    def toggle_listen(self):
        if self.server_socket:
            # Stop server
            self.server_socket.close()
            self.server_socket = None
            self.btn_listen.config(text="Khởi động Server", bg="#4f46e5")
            self.log("INFO", "Server đã dừng.")
            self.is_connected = False
            self.draw_status_light("red")
            self.lbl_status.config(text="Chưa kết nối", fg="#ef4444")
            self.btn_send_voice.config(state="disabled")
            if self.active_conn:
                self.active_conn.close()
                self.active_conn = None
        else:
            # Start Server
            port = int(self.ent_listen_port.get())
            self.server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                self.server_socket.bind(('0.0.0.0', port))
                self.server_socket.listen(1)
                self.btn_listen.config(text="Dừng Server", bg="#b91c1c")
                self.log("INFO", f"Server đang chạy trên cổng {port}. Đang đợi Peer kết nối...")
                
                self.server_thread = threading.Thread(target=self.accept_conn, daemon=True)
                self.server_thread.start()
            except Exception as e:
                self.log("ERROR", f"Không thể bind server trên cổng {port}: {e}")
                self.server_socket = None

    def accept_conn(self):
        try:
            conn, addr = self.server_socket.accept()
            self.active_conn = conn
            self.log("INFO", f"Đã nhận kết nối từ IP: {addr[0]}:{addr[1]}")
            
            # Start communication loop
            threading.Thread(target=self.handle_connection_traffic, args=(conn,), daemon=True).start()
        except Exception:
            pass

    def connect_to_peer(self):
        ip = self.ent_peer_ip.get().strip()
        port = int(self.ent_peer_port.get().strip())
        
        self.log("INFO", f"Đang kết nối tới Peer {ip}:{port}...")
        
        def run():
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.connect((ip, port))
                self.active_conn = sock
                self.log("SUCCESS", f"Kết nối TCP thành công tới {ip}:{port}.")
                
                # Perform handshake as initiator (client)
                self.run_network_handshake_initiator(sock)
                
                # Start reading traffic
                threading.Thread(target=self.handle_connection_traffic, args=(sock,), daemon=True).start()
            except Exception as e:
                self.log("ERROR", f"Không thể kết nối tới Peer: {e}")

        threading.Thread(target=run, daemon=True).start()

    # Network Handshake Processes
    def run_network_handshake_initiator(self, sock):
        try:
            self.log("HEADER", "====== KHỞI ĐẦU HANDSHAKE (SENDER) ======")
            
            # Step 1: Send "Start Voice Chat"
            self.log("INFO", 'Gửi gói: "Start Voice Chat"')
            send_msg(sock, b"Start Voice Chat")
            
            # Wait for response
            response = recv_msg(sock)
            if response != b"Connection Accepted":
                self.log("ERROR", f"Handshake thất bại: Peer phản hồi '{response}'")
                sock.close()
                return
            
            self.log("SUCCESS", 'Nhận phản hồi: "Connection Accepted"')
            
            # Exchange public key
            self.log("INFO", "Gửi khóa công khai RSA của bạn...")
            my_pub_pem = self.crypto.get_public_key_pem()
            send_msg(sock, my_pub_pem)
            
            # Receive peer public key
            self.log("INFO", "Đang nhận khóa công khai RSA từ đối phương...")
            peer_pub_pem = recv_msg(sock)
            self.crypto.load_peer_public_key(peer_pub_pem)
            self.log("SUCCESS", "Đã lưu khóa công khai RSA của đối phương.")
            
            # Step 2: Sign ID & Encrypt Session Key
            self.log("HEADER", "====== XÁC THỰC & TRAO KHÓA (SENDER) ======")
            
            # Sign my ID
            self.log("INFO", f"Ký số ID '{self.my_name}' bằng RSA/SHA-256...")
            signature_id = self.crypto.sign_id()
            
            # Generate AES key
            self.log("INFO", "Tạo khóa AES-256 phiên ngẫu nhiên (32 bytes)...")
            self.crypto.aes_key = os.urandom(32)
            self.log("CRYPTO", f"Khóa AES phiên tạo ra (hex): {self.crypto.aes_key.hex()}")
            
            # Encrypt AES key
            self.log("INFO", "Mã hóa khóa AES phiên bằng khóa công khai RSA của Peer (OAEP + SHA-256)...")
            encrypted_aes = self.crypto.encrypt_aes_key(self.crypto.aes_key)
            
            # Build Step 2 Packet
            payload = {
                "sender_id": self.my_name,
                "signed_info": base64.b64encode(signature_id).decode('utf-8'),
                "encrypted_aes_key": base64.b64encode(encrypted_aes).decode('utf-8')
            }
            packet_bytes = json.dumps(payload).encode('utf-8')
            self.log("INFO", "Gửi gói tin trao đổi khóa đã được ký & mã hóa.")
            send_msg(sock, packet_bytes)
            
            # Wait for authentication result
            auth_res = recv_msg(sock)
            if auth_res == b"AUTH_OK":
                self.log("SUCCESS", "Xác thực danh tính & Trao khóa AES thành công!")
                self.is_connected = True
                self.after(0, lambda: self.draw_status_light("green"))
                self.safe_config(self.lbl_status, text="Đã kết nối & Bật kênh bảo mật", fg="#10b981")
                if self.recorded_audio:
                    self.safe_config(self.btn_send_voice, state="normal")
            else:
                self.log("ERROR", f"Peer từ chối xác thực danh tính: {auth_res.decode('utf-8')}")
                sock.close()
                self.active_conn = None
                
        except Exception as e:
            self.log("ERROR", f"Lỗi trong quá trình Handshake: {e}")
            if sock: sock.close()
            self.active_conn = None

    def handle_connection_traffic(self, sock):
        while True:
            try:
                data = recv_msg(sock)
                if not data:
                    self.log("WARNING", "Mất kết nối với Peer.")
                    break
                
                # Check messages
                if data == b"Start Voice Chat":
                    self.log("HEADER", "====== NHẬN YÊU CẦU HANDSHAKE (RECEIVER) ======")
                    self.log("INFO", 'Nhận: "Start Voice Chat"')
                    
                    # Send Accepted
                    self.log("INFO", 'Gửi phản hồi: "Connection Accepted"')
                    send_msg(sock, b"Connection Accepted")
                    
                    # Receive client's public key
                    self.log("INFO", "Đang nhận khóa công khai RSA của đối phương...")
                    peer_pub_pem = recv_msg(sock)
                    self.crypto.load_peer_public_key(peer_pub_pem)
                    self.log("SUCCESS", "Đã nhận khóa công khai RSA từ Sender.")
                    
                    # Send my public key
                    self.log("INFO", "Gửi khóa công khai RSA của bạn...")
                    my_pub_pem = self.crypto.get_public_key_pem()
                    send_msg(sock, my_pub_pem)
                    
                elif b"sender_id" in data and b"signed_info" in data:
                    # Authentication & Key Exchange packet
                    self.log("HEADER", "====== KIỂM TRA DỰ LIỆU XÁC THỰC & GIẢI MÃ KHÓA (RECEIVER) ======")
                    payload = json.loads(data.decode('utf-8'))
                    
                    peer_id = payload["sender_id"]
                    signature_id = base64.b64decode(payload["signed_info"])
                    encrypted_aes = base64.b64decode(payload["encrypted_aes_key"])
                    
                    # Verify ID Signature
                    self.log("INFO", f"Đang xác thực chữ ký của ID: '{peer_id}'...")
                    is_sig_valid = self.crypto.verify_peer_id(peer_id, signature_id)
                    
                    if not is_sig_valid:
                        self.log("ERROR", "Xác thực chữ ký ID THẤT BẠI!")
                        send_msg(sock, b"AUTH_FAIL: Signature of ID is invalid")
                        continue
                    
                    self.log("SUCCESS", f"Xác thực chữ ký ID '{peer_id}' THÀNH CÔNG.")
                    self.peer_name = peer_id
                    
                    # Decrypt AES Key
                    try:
                        self.log("INFO", "Đang giải mã khóa AES phiên bằng khóa RSA private của bạn...")
                        self.crypto.aes_key = self.crypto.decrypt_aes_key(encrypted_aes)
                        self.log("CRYPTO", f"Giải mã khóa AES phiên thành công. Khóa: {self.crypto.aes_key.hex()}")
                        send_msg(sock, b"AUTH_OK")
                        
                        self.is_connected = True
                        self.after(0, lambda: self.draw_status_light("green"))
                        self.safe_config(self.lbl_status, text=f"Đã kết nối với {self.peer_name}", fg="#10b981")
                        if self.recorded_audio:
                            self.safe_config(self.btn_send_voice, state="normal")
                    except Exception as e:
                        self.log("ERROR", f"Không thể giải mã khóa AES phiên: {e}")
                        send_msg(sock, b"AUTH_FAIL: Decryption of AES key failed")
                        
                elif b"cipher" in data and b"hash" in data:
                    # Received encrypted audio package
                    self.log("HEADER", "====== NHẬN GÓI TIN MÃ HÓA ÂM THANH ======")
                    self.log("INFO", "Đã nhận gói dữ liệu âm thanh từ đối phương.")
                    
                    payload = json.loads(data.decode('utf-8'))
                    iv_b64 = payload["iv"]
                    cipher_b64 = payload["cipher"]
                    received_hash = payload["hash"]
                    sig_b64 = payload["sig"]
                    
                    iv = base64.b64decode(iv_b64)
                    ciphertext = base64.b64decode(cipher_b64)
                    signature = base64.b64decode(sig_b64)
                    
                    # 1. Verify integrity hash: SHA-256(IV || ciphertext)
                    self.log("INFO", "Kiểm tra tính toàn vẹn (Integrity checking)...")
                    computed_hash_bytes = self.crypto.calculate_integrity_hash(iv, ciphertext)
                    computed_hash_hex = computed_hash_bytes.hex()
                    
                    self.log("CRYPTO", f"Hash nhận được: {received_hash}")
                    self.log("CRYPTO", f"Hash tính toán: {computed_hash_hex}")
                    
                    if computed_hash_hex != received_hash:
                        self.log("ERROR", "Kiểm tra toàn vẹn THẤT BẠI: Mã hash không trùng khớp!")
                        send_msg(sock, b"NACK: Integrity verification failed (hash mismatch)")
                        continue
                    
                    self.log("SUCCESS", "Kiểm tra tính toàn vẹn THÀNH CÔNG (SHA-256 hash trùng khớp).")
                    
                    # 2. Verify signature on hash
                    self.log("INFO", "Xác thực chữ ký số RSA/SHA-256 của gói tin...")
                    is_sig_valid = self.crypto.verify_hash_signature(computed_hash_bytes, signature)
                    
                    if not is_sig_valid:
                        self.log("ERROR", "Xác thực chữ ký số THẤT BẠI!")
                        send_msg(sock, b"NACK: Digital signature verification failed")
                        continue
                        
                    self.log("SUCCESS", "Xác thực chữ ký số THÀNH CÔNG (Chữ ký hợp lệ).")
                    
                    # 3. Decrypt audio
                    try:
                        self.log("INFO", "Giải mã tin nhắn âm thanh bằng AES-256-CBC...")
                        self.decrypted_audio = self.crypto.decrypt_audio(iv, ciphertext)
                        self.log("SUCCESS", f"Giải mã thành công ({len(self.decrypted_audio)} bytes).")
                        
                        # Enable play received button
                        self.safe_config(self.btn_play_received, state="normal")
                        
                        # Send ACK
                        self.log("INFO", "Gửi phản hồi ACK tới Peer...")
                        send_msg(sock, b"ACK: Received & Verified Voice Message successfully")
                        
                        # Autoplay received voice message
                        self.log("INFO", "Tự động phát lại tin nhắn âm thanh vừa nhận...")
                        self.play_received()
                        
                    except Exception as e:
                        self.log("ERROR", f"Lỗi trong quá trình giải mã AES: {e}")
                        send_msg(sock, b"NACK: AES Decryption failed")
                
                elif data.startswith(b"ACK"):
                    self.log("SUCCESS", f"Peer phản hồi: {data.decode('utf-8')}")
                    
                elif data.startswith(b"NACK"):
                    self.log("ERROR", f"Peer phản hồi lỗi: {data.decode('utf-8')}")
                    
            except Exception as e:
                self.log("WARNING", f"Lỗi đọc socket hoặc ngắt kết nối: {e}")
                break
                
        self.is_connected = False
        self.after(0, lambda: self.draw_status_light("red"))
        self.safe_config(self.lbl_status, text="Chưa kết nối", fg="#ef4444")
        self.safe_config(self.btn_send_voice, state="disabled")
        sock.close()
        self.active_conn = None

    def send_encrypted_audio(self):
        if not self.active_conn or not self.is_connected:
            messagebox.showerror("Lỗi", "Chưa thiết lập kênh bảo mật với Peer.")
            return
        if not self.recorded_audio:
            messagebox.showerror("Lỗi", "Vui lòng ghi âm tin nhắn âm thanh trước.")
            return
            
        self.btn_send_voice.config(state="disabled")
        
        def run():
            try:
                self.log("HEADER", "====== BẮT ĐẦU MÃ HÓA & GỬI ÂM THANH (SENDER) ======")
                
                # 1. Encrypt audio with AES-256 (CBC)
                self.log("INFO", "Mã hóa tin nhắn âm thanh bằng AES-256-CBC...")
                iv, ciphertext = self.crypto.encrypt_audio(self.recorded_audio)
                
                self.log("CRYPTO", f"IV ngẫu nhiên (hex): {iv.hex()}")
                self.log("CRYPTO", f"Độ dài mã hóa (ciphertext): {len(ciphertext)} bytes")
                
                # 2. Hash: SHA-256(IV || ciphertext)
                self.log("INFO", "Tính toán mã hash toàn vẹn SHA-256(IV || ciphertext)...")
                hash_digest = self.crypto.calculate_integrity_hash(iv, ciphertext)
                hash_hex = hash_digest.hex()
                self.log("CRYPTO", f"Hash SHA-256 (hex): {hash_hex}")
                
                # 3. Sign hash using RSA
                self.log("INFO", "Ký số mã hash bằng khóa RSA private của bạn (RSA-SHA256)...")
                signature = self.crypto.sign_hash(hash_digest)
                
                # 4. Pack and send JSON
                payload = {
                    "iv": base64.b64encode(iv).decode('utf-8'),
                    "cipher": base64.b64encode(ciphertext).decode('utf-8'),
                    "hash": hash_hex,
                    "sig": base64.b64encode(signature).decode('utf-8')
                }
                
                packet_bytes = json.dumps(payload).encode('utf-8')
                self.log("INFO", f"Gửi gói tin âm thanh ({len(packet_bytes)} bytes)...")
                send_msg(self.active_conn, packet_bytes)
                
            except Exception as e:
                self.log("ERROR", f"Không thể mã hóa và gửi âm thanh: {e}")
                
            self.safe_config(self.btn_send_voice, state="normal")
            
        threading.Thread(target=run, daemon=True).start()

    # Local Simulation Flow
    def run_simulation(self):
        self.btn_run_sim.config(state="disabled")
        
        def run():
            try:
                self.log("HEADER", "================ MÔ PHỎNG TOÀN BỘ QUY TRÌNH KÊNH TRUYỀN BẢO MẬT ================")
                
                # Setup simulated Alice and Bob
                self.log("INFO", "[Alice] Khởi tạo Engine và cặp khóa RSA 2048-bit...")
                alice = CryptoEngine("Alice_Sender")
                self.log("INFO", "[Bob] Khởi tạo Engine và cặp khóa RSA 2048-bit...")
                bob = CryptoEngine("Bob_Receiver")
                
                time.sleep(0.5)
                
                # 1. Handshake
                self.log("HEADER", "1. LUỒNG HANDSHAKE MÔ PHỎNG")
                self.log("INFO", "[Alice] Gửi thông điệp: 'Start Voice Chat'")
                self.log("INFO", "[Bob] Nhận: 'Start Voice Chat'. Phản hồi: 'Connection Accepted'")
                
                # Exchange keys
                self.log("INFO", "[Alice] Gửi khóa công khai RSA cho Bob.")
                bob.load_peer_public_key(alice.get_public_key_pem())
                self.log("INFO", "[Bob] Nhận khóa công khai của Alice. Gửi lại khóa công khai RSA cho Alice.")
                alice.load_peer_public_key(bob.get_public_key_pem())
                self.log("SUCCESS", "Trao đổi khóa RSA công khai hoàn tất giữa Alice & Bob.")
                
                time.sleep(0.8)
                
                # 2. Key Exchange & Authentication
                self.log("HEADER", "2. XÁC THỰC & TRAO KHÓA MÔ PHỎNG")
                self.log("INFO", "[Alice] Ký số ID 'Alice_Sender' bằng RSA private key (SHA-256)...")
                alice_sig_id = alice.sign_id()
                
                # Alice generates AES Session Key
                self.log("INFO", "[Alice] Tạo khóa AES-256 phiên ngẫu nhiên...")
                session_key = os.urandom(32)
                alice.aes_key = session_key
                self.log("CRYPTO", f"Khóa AES tạo ra (hex): {session_key.hex()}")
                
                # Alice encrypts AES Key with Bob's public key
                self.log("INFO", "[Alice] Mã hóa khóa AES bằng khóa công khai RSA của Bob (OAEP + SHA-256)...")
                encrypted_aes_key = alice.encrypt_aes_key(session_key)
                
                # Simulation Packet Transmission
                self.log("INFO", "[Alice] Gửi gói tin: { signed_info, encrypted_aes_key }")
                
                # Bob processes key exchange
                self.log("INFO", "[Bob] Nhận gói tin xác thực danh tính.")
                self.log("INFO", "[Bob] Xác thực chữ ký của Alice đối với ID 'Alice_Sender'...")
                is_id_valid = bob.verify_peer_id("Alice_Sender", alice_sig_id)
                if not is_id_valid:
                    self.log("ERROR", "[Bob] Xác thực chữ ký ID Alice THẤT BẠI!")
                    return
                self.log("SUCCESS", "[Bob] Xác thực chữ ký ID Alice THÀNH CÔNG.")
                
                # Bob decrypts AES key
                self.log("INFO", "[Bob] Giải mã khóa AES bằng khóa RSA private của Bob...")
                bob.aes_key = bob.decrypt_aes_key(encrypted_aes_key)
                self.log("CRYPTO", f"[Bob] Khóa AES phiên giải mã được (hex): {bob.aes_key.hex()}")
                self.log("SUCCESS", "Kênh bảo mật (Session Key Exchange) đã được thiết lập thành công.")
                
                time.sleep(0.8)
                
                # 3. Encrypt Voice Message & Compute Integrity
                self.log("HEADER", "3. MÃ HÓA TIN NHẮN ÂM THANH & KIỂM TRA TOÀN VẸN")
                
                # Record or simulated audio
                audio_source = self.recorded_audio
                if not audio_source:
                    self.log("WARNING", "Chưa ghi âm audio local. Đang tự động tạo âm thanh thử nghiệm...")
                    audio_source = self.audio_helper.generate_mock_audio(2)
                    self.log("INFO", f"Tạo âm thanh thử nghiệm thành công: {len(audio_source)} bytes.")
                
                self.log("INFO", "[Alice] Mã hóa dữ liệu âm thanh bằng khóa AES phiên (AES-256-CBC)...")
                iv, ciphertext = alice.encrypt_audio(audio_source)
                self.log("CRYPTO", f"IV ngẫu nhiên: {iv.hex()}")
                self.log("CRYPTO", f"Ciphertext size: {len(ciphertext)} bytes")
                
                # Hash = SHA-256(IV || ciphertext)
                self.log("INFO", "[Alice] Tính toán hash SHA-256(IV || ciphertext)...")
                hash_digest = alice.calculate_integrity_hash(iv, ciphertext)
                self.log("CRYPTO", f"Hash SHA-256: {hash_digest.hex()}")
                
                # Alice signs the hash
                self.log("INFO", "[Alice] Ký số RSA trên mã hash (RSA/SHA-256)...")
                sig_hash = alice.sign_hash(hash_digest)
                
                # Alice sends: { iv, cipher, hash, sig }
                self.log("INFO", "[Alice] Gửi gói tin âm thanh bảo mật chứa { iv, cipher, hash, sig }.")
                
                time.sleep(0.8)
                
                # 4. Bob (Receiver) processes audio
                self.log("HEADER", "4. PHÍA NGƯỜI NHẬN (BOB)")
                self.log("INFO", "[Bob] Nhận gói tin âm thanh từ Alice.")
                
                # Check integrity hash
                self.log("INFO", "[Bob] Kiểm tra toàn vẹn gói tin bằng cách tính hash SHA-256(IV || ciphertext)...")
                bob_computed_hash = bob.calculate_integrity_hash(iv, ciphertext)
                self.log("CRYPTO", f"[Bob] Hash tính được: {bob_computed_hash.hex()}")
                self.log("CRYPTO", f"[Alice] Hash nhận được: {hash_digest.hex()}")
                
                if bob_computed_hash != hash_digest:
                    self.log("ERROR", "[Bob] Lỗi Toàn vẹn: Hash không đồng nhất! Gửi NACK.")
                    return
                self.log("SUCCESS", "[Bob] Kiểm tra toàn vẹn THÀNH CÔNG.")
                
                # Verify digital signature
                self.log("INFO", "[Bob] Xác thực chữ ký số trên mã hash sử dụng khóa công khai của Alice...")
                is_sig_valid = bob.verify_hash_signature(bob_computed_hash, sig_hash)
                if not is_sig_valid:
                    self.log("ERROR", "[Bob] Lỗi Chữ ký: Xác thực chữ ký số thất bại! Gửi NACK.")
                    return
                self.log("SUCCESS", "[Bob] Chữ ký số HỢP LỆ.")
                
                # Decrypt audio
                self.log("INFO", "[Bob] Giải mã âm thanh bằng khóa AES phiên và IV...")
                decrypted_audio = bob.decrypt_audio(iv, ciphertext)
                self.log("SUCCESS", f"[Bob] Giải mã thành công ({len(decrypted_audio)} bytes).")
                
                # Playback
                self.log("INFO", "[Bob] Đang phát lại tin nhắn âm thanh nhận được...")
                self.audio_helper.play(decrypted_audio)
                
                # Send ACK
                self.log("SUCCESS", "[Bob] Phát thành công. Gửi thông điệp phản hồi: 'ACK: Success'")
                self.log("HEADER", "================ MÔ PHỎNG HOÀN TẤT THÀNH CÔNG ================")
                
            except Exception as e:
                self.log("ERROR", f"Lỗi trong quá trình chạy mô phỏng: {e}")
                import traceback
                traceback.print_exc()
                
            self.safe_config(self.btn_run_sim, state="normal")
            
        threading.Thread(target=run, daemon=True).start()


if __name__ == "__main__":
    app = VoiceChatApp()
    app.mainloop()
