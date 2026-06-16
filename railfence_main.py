import sys
import os
from PyQt5 import QtWidgets, uic
from PyQt5.QtWidgets import QMessageBox

class RailFenceCipher:
    """Lớp xử lý Mã hóa và Giải mã bằng thuật toán Rail Fence (Mã hóa hàng rào)."""

    @staticmethod
    def encrypt(text: str, key: int) -> str:
        """
        Mã hóa chuỗi văn bản bằng thuật toán Rail Fence:
        1. Tạo một ma trận rỗng có số hàng = key và số cột = độ dài văn bản.
        2. Điền các ký tự của văn bản vào ma trận theo hình zig-zag (lên và xuống).
        3. Đọc ma trận theo từng dòng từ trên xuống dưới để thu được bản mã (Ciphertext).
        """
        if key <= 1 or len(text) <= 1:
            return text

        # Khởi tạo ma trận rỗng dùng None làm giá trị mặc định để tránh lỗi ký tự đặc biệt
        rail = [[None for _ in range(len(text))] for _ in range(key)]
        
        dir_down = False
        row, col = 0, 0
        
        # Điền các ký tự theo đường zig-zag
        for char in text:
            # Đảo chiều hướng đi khi chạm hàng rào trên cùng hoặc dưới cùng
            if row == 0 or row == key - 1:
                dir_down = not dir_down
                
            rail[row][col] = char
            col += 1
            
            # Di chuyển lên hoặc xuống hàng tiếp theo
            if dir_down:
                row += 1
            else:
                row -= 1
                
        # Thu thập các ký tự dòng theo dòng để tạo bản mã
        result = []
        for r in range(key):
            for c in range(len(text)):
                if rail[r][c] is not None:
                    result.append(rail[r][c])
                    
        return "".join(result)

    @staticmethod
    def decrypt(ciphertext: str, key: int) -> str:
        """
        Giải mã chuỗi văn bản bằng thuật toán Rail Fence:
        1. Tạo ma trận rỗng và đánh dấu đường đi zig-zag tương tự như khi mã hóa.
        2. Điền các ký tự của bản mã (Ciphertext) vào các vị trí đã đánh dấu theo từng dòng từ trên xuống.
        3. Đọc ma trận theo đường zig-zag để khôi phục văn bản gốc (Plaintext).
        """
        if key <= 1 or len(ciphertext) <= 1:
            return ciphertext

        # Khởi tạo ma trận rỗng
        rail = [[None for _ in range(len(ciphertext))] for _ in range(key)]
        
        dir_down = None
        row, col = 0, 0
        
        # Đánh dấu đường đi zig-zag bằng giá trị True
        for i in range(len(ciphertext)):
            if row == 0:
                dir_down = True
            elif row == key - 1:
                dir_down = False
                
            rail[row][col] = True
            col += 1
            
            if dir_down:
                row += 1
            else:
                row -= 1
                
        # Điền các ký tự bản mã vào các ô đã được đánh dấu
        idx = 0
        for r in range(key):
            for c in range(len(ciphertext)):
                if rail[r][c] is True and idx < len(ciphertext):
                    rail[r][c] = ciphertext[idx]
                    idx += 1
                    
        # Đọc lại ma trận theo hướng zig-zag để khôi phục văn bản gốc
        result = []
        row, col = 0, 0
        for i in range(len(ciphertext)):
            if row == 0:
                dir_down = True
            elif row == key - 1:
                dir_down = False
                
            if rail[row][col] is not None:
                result.append(rail[row][col])
                col += 1
                
            if dir_down:
                row += 1
            else:
                row -= 1
                
        return "".join(result)


class RailFenceApp(QtWidgets.QMainWindow):
    """Lớp giao diện ứng dụng quản lý việc nạp file .ui của Rail Fence và liên kết sự kiện."""

    def __init__(self):
        super(RailFenceApp, self).__init__()
        
        # Nạp trực tiếp file UI vẽ từ Qt Designer
        ui_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'railfence.ui')
        if not os.path.exists(ui_path):
            QMessageBox.critical(self, "Lỗi", f"Không tìm thấy file giao diện {ui_path}!\nVui lòng đặt file railfence.ui vào cùng thư mục với file code này.")
            sys.exit(1)
            
        uic.loadUi(ui_path, self)
        
        # Liên kết các sự kiện nút bấm với logic tương ứng
        self.pushButton.clicked.connect(self.encrypt_text)
        self.pushButton_2.clicked.connect(self.decrypt_text)

    def encrypt_text(self):
        """Lấy Plaintext và khóa Key từ giao diện, tiến hành mã hóa và hiển thị kết quả."""
        plaintext = self.plainTextEdit.toPlainText()
        key = self.spinBox.value()
        
        if not plaintext.strip():
            QMessageBox.warning(self, "Cảnh báo", "Vui lòng nhập văn bản cần mã hóa vào ô Plaintext!")
            return
            
        try:
            ciphertext = RailFenceCipher.encrypt(plaintext, key)
            self.plainTextEdit_2.setPlainText(ciphertext)
        except Exception as e:
            QMessageBox.critical(self, "Lỗi Mã Hóa", f"Đã xảy ra lỗi trong quá trình mã hóa:\n{str(e)}")

    def decrypt_text(self):
        """Lấy Ciphertext và khóa Key từ giao diện, tiến hành giải mã và hiển thị kết quả."""
        ciphertext = self.plainTextEdit_2.toPlainText()
        key = self.spinBox.value()
        
        if not ciphertext.strip():
            QMessageBox.warning(self, "Cảnh báo", "Vui lòng nhập văn bản cần giải mã vào ô Ciphertext!")
            return
            
        try:
            plaintext = RailFenceCipher.decrypt(ciphertext, key)
            self.plainTextEdit.setPlainText(plaintext)
            QMessageBox.information(self, "Thành Công", "Giải mã Rail Fence thành công! Văn bản gốc đã được hiển thị lại ở ô Plaintext.")
        except Exception as e:
            QMessageBox.critical(self, "Lỗi Giải Mã", f"Giải mã thất bại!\nChi tiết lỗi: {str(e)}")


if __name__ == '__main__':
    app = QtWidgets.QApplication(sys.argv)
    window = RailFenceApp()
    window.show()
    sys.exit(app.exec_())
