import sys
import os
import base64
from PyQt5 import QtWidgets, uic
from PyQt5.QtWidgets import QMessageBox

# Thư viện cryptography được sử dụng để thực hiện mã hóa ECC và AES
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

class ECIES:
    """
    Lớp xử lý Mã hóa/Giải mã lai ECIES (Elliptic Curve Integrated Encryption Scheme).
    Mã hóa lai kết hợp thế mạnh của ECC (trao đổi khóa bảo mật) và AES (mã hóa dữ liệu nhanh, dung lượng lớn).
    """

    @staticmethod
    def generate_key_pair():
        """Sinh cặp khóa ECC mặc định dùng đường cong tiêu chuẩn SECP256R1 (NIST P-256)."""
        private_key = ec.generate_private_key(ec.SECP256R1())
        public_key = private_key.public_key()
        return private_key, public_key

    @staticmethod
    def encrypt(receiver_public_key, plaintext: str) -> str:
        """
        Mã hóa văn bản gốc bằng ECIES:
        1. Sinh cặp khóa ECC tạm thời (ephemeral key).
        2. Dùng ECDH giữa khóa riêng tạm thời và khóa công khai người nhận để tạo khóa dùng chung (shared secret).
        3. Dẫn xuất khóa AES 256-bit bằng HKDF-SHA256.
        4. Mã hóa plaintext bằng AES-GCM (an toàn, chống giả mạo).
        5. Đóng gói: Ephemeral Public Key (65 bytes) + Nonce (12 bytes) + Ciphertext.
        6. Chuyển sang Base64 để hiển thị dưới dạng chuỗi văn bản.
        """
        plaintext_bytes = plaintext.encode('utf-8')
        
        # 1. Sinh khóa tạm thời (ephemeral key)
        ephemeral_private_key = ec.generate_private_key(ec.SECP256R1())
        ephemeral_public_key = ephemeral_private_key.public_key()
        
        # Chuyển khóa công khai tạm thời thành dạng byte (65 bytes uncompressed: 0x04 + X + Y)
        ephemeral_pub_bytes = ephemeral_public_key.public_bytes(
            encoding=serialization.Encoding.X962,
            format=serialization.PublicFormat.UncompressedPoint
        )
        
        # 2. Thực hiện ECDH để tính khóa dùng chung
        shared_secret = ephemeral_private_key.exchange(ec.ECDH(), receiver_public_key)
        
        # 3. Dẫn xuất khóa AES-GCM từ khóa dùng chung qua HKDF
        derived_key = HKDF(
            algorithm=hashes.SHA256(),
            length=32, # Khóa AES 256-bit (32 bytes)
            salt=None,
            info=b"ecies-aes-gcm",
        ).derive(shared_secret)
        
        # 4. Mã hóa bằng AES-GCM
        aesgcm = AESGCM(derived_key)
        nonce = os.urandom(12) # GCM yêu cầu nonce 96-bit (12 bytes)
        ciphertext = aesgcm.encrypt(nonce, plaintext_bytes, None)
        
        # 5. Đóng gói dữ liệu mã hóa: Khóa công khai tạm thời + Nonce + Ciphertext (bao gồm tag GCM ở cuối)
        packed_payload = ephemeral_pub_bytes + nonce + ciphertext
        
        # Chuyển đổi sang Base64
        return base64.b64encode(packed_payload).decode('utf-8')

    @staticmethod
    def decrypt(receiver_private_key, ciphertext_b64: str) -> str:
        """
        Giải mã văn bản đã mã hóa bằng ECIES:
        1. Giải mã Base64 sang dạng bytes.
        2. Tách Ephemeral Public Key (65 bytes), Nonce (12 bytes), và Ciphertext.
        3. Dùng ECDH giữa khóa riêng của mình (người nhận) và Ephemeral Public Key để tạo khóa dùng chung.
        4. Dẫn xuất khóa AES 256-bit qua HKDF-SHA256 tương tự lúc mã hóa.
        5. Giải mã và kiểm tra tính toàn vẹn dữ liệu bằng AES-GCM.
        """
        # Giải mã chuỗi Base64
        packed_payload = base64.b64decode(ciphertext_b64.encode('utf-8'))
        
        # Kiểm tra độ dài tối thiểu (65 bytes khóa công khai + 12 bytes nonce + ít nhất 16 bytes tag GCM)
        if len(packed_payload) < 65 + 12 + 16:
            raise ValueError("Dữ liệu mã hóa không đúng định dạng ECIES hoặc bị lỗi/thiếu.")
            
        # Tách các thành phần
        ephemeral_pub_bytes = packed_payload[:65]
        nonce = packed_payload[65:77]
        ciphertext = packed_payload[77:]
        
        # Khôi phục khóa công khai tạm thời
        ephemeral_public_key = ec.EllipticCurvePublicKey.from_encoded_point(
            ec.SECP256R1(),
            ephemeral_pub_bytes
        )
        
        # Thực hiện ECDH
        shared_secret = receiver_private_key.exchange(ec.ECDH(), ephemeral_public_key)
        
        # Dẫn xuất khóa đối xứng AES từ khóa dùng chung qua HKDF
        derived_key = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=None,
            info=b"ecies-aes-gcm",
        ).derive(shared_secret)
        
        # Giải mã bằng AES-GCM
        aesgcm = AESGCM(derived_key)
        plaintext_bytes = aesgcm.decrypt(nonce, ciphertext, None)
        
        return plaintext_bytes.decode('utf-8')


class ECCApp(QtWidgets.QMainWindow):
    """Lớp giao diện ứng dụng quản lý việc nạp file .ui và liên kết sự kiện nút bấm."""

    def __init__(self):
        super(ECCApp, self).__init__()
        
        # Nạp trực tiếp file UI vẽ từ Qt Designer
        # Đảm bảo file mainwindow.ui nằm chung thư mục với main.py
        ui_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'mainwindow.ui')
        if not os.path.exists(ui_path):
            QMessageBox.critical(self, "Lỗi", f"Không tìm thấy file giao diện {ui_path}!\nVui lòng đặt file mainwindow.ui vào cùng thư mục với file code này.")
            sys.exit(1)
            
        uic.loadUi(ui_path, self)
        
        # Sinh tự động cặp khóa ECC (Private/Public Key) mặc định để ứng dụng sẵn sàng chạy thử nghiệm
        self.private_key, self.public_key = ECIES.generate_key_pair()
        
        # Hiển thị thông tin cặp khóa đã sinh lên console của VS Code để người dùng dễ theo dõi
        self._print_keys_to_console()
        
        # Liên kết sự kiện các nút bấm (pushButton: Encrypt, pushButton_2: Decrypt)
        self.pushButton.clicked.connect(self.encrypt_text)
        self.pushButton_2.clicked.connect(self.decrypt_text)

    def _print_keys_to_console(self):
        """In thông tin cặp khóa ECC mặc định của người nhận ở định dạng PEM lên console."""
        priv_pem = self.private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption()
        ).decode('utf-8')
        
        pub_pem = self.public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        ).decode('utf-8')
        
        print("\n" + "="*50)
        print("    CẶP KHÓA ECC (SECP256R1) ĐÃ ĐƯỢC KHỞI TẠO MẶC ĐỊNH")
        print("="*50)
        print("--- PRIVATE KEY (Khóa bí mật - Dùng để giải mã) ---")
        print(priv_pem.strip())
        print("-"*50)
        print("--- PUBLIC KEY (Khóa công khai - Dùng để mã hóa) ---")
        print(pub_pem.strip())
        print("="*50 + "\n")

    def encrypt_text(self):
        """Lấy Plaintext từ plainTextEdit, mã hóa và hiển thị Base64 vào plainTextEdit_2."""
        plaintext = self.plainTextEdit.toPlainText()
        if not plaintext.strip():
            QMessageBox.warning(self, "Cảnh báo", "Vui lòng nhập văn bản cần mã hóa vào ô Plaintext!")
            return
            
        try:
            # Tiến hành mã hóa bằng khóa công khai mặc định
            ciphertext_b64 = ECIES.encrypt(self.public_key, plaintext)
            
            # Hiển thị kết quả vào ô plainTextEdit_2
            self.plainTextEdit_2.setPlainText(ciphertext_b64)
            
        except Exception as e:
            QMessageBox.critical(self, "Lỗi Mã Hóa", f"Đã xảy ra lỗi trong quá trình mã hóa:\n{str(e)}")

    def decrypt_text(self):
        """Lấy Ciphertext từ plainTextEdit_2, giải mã và hiển thị lại kết quả vào plainTextEdit."""
        ciphertext_b64 = self.plainTextEdit_2.toPlainText().strip()
        if not ciphertext_b64:
            QMessageBox.warning(self, "Cảnh báo", "Vui lòng nhập/dán chuỗi Base64 cần giải mã vào ô Ciphertext!")
            return
            
        try:
            # Tiến hành giải mã bằng khóa bí mật mặc định
            plaintext = ECIES.decrypt(self.private_key, ciphertext_b64)
            
            # Hiển thị đè văn bản gốc lên ô plainTextEdit
            self.plainTextEdit.setPlainText(plaintext)
            
            # Hiển thị thông báo thành công
            QMessageBox.information(self, "Thành Công", "Giải mã ECC (ECIES) thành công! Văn bản gốc đã được hiển thị lại ở ô Plaintext.")
            
        except Exception as e:
            QMessageBox.critical(self, "Lỗi Giải Mã", f"Giải mã thất bại! Chuỗi mã hóa không hợp lệ hoặc bị lỗi.\nChi tiết lỗi: {str(e)}")


if __name__ == '__main__':
    app = QtWidgets.QApplication(sys.argv)
    window = ECCApp()
    window.show()
    sys.exit(app.exec_())
