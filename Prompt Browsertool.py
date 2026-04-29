# -*- coding: utf-8 -*-
import os
import subprocess
import json
import threading
import time
import sys
import base64
import urllib.request
import urllib.error
import shutil
import hashlib

# 尝试引入 keyring 以实现真正的操作系统级安全凭据管理
try:
    import keyring
    HAS_KEYRING = True
except ImportError:
    HAS_KEYRING = False

def get_resource_path(relative_path):
    if hasattr(sys, '_MEIPASS'):
        return os.path.join(sys._MEIPASS, relative_path).replace("\\", "/")
    return os.path.join(os.path.dirname(os.path.abspath(__file__)), relative_path).replace("\\", "/")

def open_with_default_app(path):
    """跨平台通用：用系统默认程序打开文件或目录"""
    try:
        if sys.platform == "win32":
            os.startfile(path)
        elif sys.platform == "darwin":
            subprocess.call(["open", path])
        else:
            subprocess.call(["xdg-open", path])
    except Exception as e:
        print(f"打开失败: {e}")

# 兼容 PySide2 与 PySide6
try:
    from PySide6 import QtWidgets, QtCore, QtGui
except ImportError:
    from PySide2 import QtWidgets, QtCore, QtGui

# ==========================================
# 配置常量
# ==========================================
ALLOWED_UPLOAD_EXTENSIONS = {
    '.mp4', '.mov', '.mxf', '.webm', '.avi', '.mkv', '.flv', '.wmv', '.m4v',
    '.jpg', '.jpeg', '.png', '.exr', '.tif', '.tiff', '.webp', '.tga', '.bmp', '.gif',
    '.txt', '.md', '.psd', '.xcf', '.ai'
}

MAX_UPLOAD_FILE_SIZE = 500 * 1024 * 1024  
MAX_IMAGE_SIZE = 50 * 1024 * 1024         
MAX_VIDEO_SIZE = 2 * 1024 * 1024 * 1024   

# ==========================================
# 秘密管理器与路径验证器
# ==========================================
class SecretManager:
    SECRETS_DIR = os.path.join(os.path.expanduser("~"), ".prompt_browser_secrets").replace("\\", "/")
    _XOR_KEY = "prompt_browsertool_sec_key"
    
    @staticmethod
    def _xor_crypt(text):
        return "".join(chr(ord(c) ^ ord(SecretManager._XOR_KEY[i % len(SecretManager._XOR_KEY)])) for i, c in enumerate(text))
    
    @staticmethod
    def ensure_secrets_dir():
        if not os.path.exists(SecretManager.SECRETS_DIR): os.makedirs(SecretManager.SECRETS_DIR)
        if sys.platform != "win32":
            try: os.chmod(SecretManager.SECRETS_DIR, 0o700)
            except: pass
    
    @staticmethod
    def save_secret(service, account, secret):
        if HAS_KEYRING:
            try:
                keyring.set_password(service, account, secret)
                return True
            except Exception: pass
        try:
            SecretManager.ensure_secrets_dir()
            encoded = base64.b64encode(SecretManager._xor_crypt(secret).encode('utf-8')).decode('utf-8')
            secret_file = os.path.join(SecretManager.SECRETS_DIR, f"{service}_{account}.key").replace("\\", "/")
            with open(secret_file, "w", encoding="utf-8") as f: f.write(encoded)
            if sys.platform != "win32":
                try: os.chmod(secret_file, 0o600)
                except: pass
            return True
        except Exception: return False
    
    @staticmethod
    def get_secret(service, account):
        if HAS_KEYRING:
            try:
                secret = keyring.get_password(service, account)
                if secret: return secret
            except Exception: pass
        try:
            secret_file = os.path.join(SecretManager.SECRETS_DIR, f"{service}_{account}.key").replace("\\", "/")
            if os.path.exists(secret_file):
                with open(secret_file, "r", encoding="utf-8") as f: encoded = f.read()
                return SecretManager._xor_crypt(base64.b64decode(encoded.encode('utf-8')).decode('utf-8'))
            return None
        except Exception: return None
    
    @staticmethod
    def delete_secret(service, account):
        if HAS_KEYRING:
            try: keyring.delete_password(service, account)
            except Exception: pass
        try:
            secret_file = os.path.join(SecretManager.SECRETS_DIR, f"{service}_{account}.key").replace("\\", "/")
            if os.path.exists(secret_file):
                os.remove(secret_file)
                return True
        except: pass
        return False

class PathValidator:
    @staticmethod
    def get_allowed_roots():
        allowed = []
        home = os.path.expanduser("~").replace("\\", "/")
        allowed.append(home)
        for folder in ["Desktop", "Documents", "Downloads", "Pictures", "Videos"]:
            path = os.path.join(home, folder).replace("\\", "/")
            if os.path.exists(path): allowed.append(path)
        if sys.platform == "win32":
            import string
            for drive in string.ascii_uppercase:
                drive_path = f"{drive}:/"
                if os.path.exists(drive_path): allowed.append(drive_path)
        else:
            for path in ["/home", "/Users", "/tmp", "/var/tmp", "/Volumes", "/mnt"]:
                if os.path.exists(path): allowed.append(path)
        return allowed
    
    @staticmethod
    def is_path_safe(path):
        try:
            path_norm = os.path.normpath(os.path.abspath(path))
            if os.path.islink(path_norm): return False, "不允许访问符号链接"
            allowed_roots = PathValidator.get_allowed_roots()
            is_allowed = False
            for root in allowed_roots:
                root_norm = os.path.normpath(os.path.abspath(root))
                try:
                    if os.path.commonpath([path_norm, root_norm]) == root_norm:
                        is_allowed = True; break
                except ValueError: continue 
            if not is_allowed: return False, "路径超出允许范围。请将素材放入常见的用户目录或本地磁盘下。"
            if not os.path.exists(path_norm): return False, "路径不存在"
            if not os.access(path_norm, os.R_OK): return False, "没有权限访问此路径"
            return True, None
        except Exception as e: return False, f"路径验证错误: {str(e)}"

# ==========================================
# 主题与 UI 组件 QSS
# ==========================================
DARK_THEME_QSS = """
QWidget { background-color: #232323; color: #cccccc; font-family: "Segoe UI", "Microsoft YaHei", sans-serif; font-size: 13px; }
QListWidget { background-color: #1e1e1e; border: 1px solid #333333; border-radius: 6px; padding: 5px; outline: none; }
QListWidget::item { border-radius: 4px; margin: 2px; }
QListWidget::item:hover { background-color: #383838; }
QListWidget::item:selected { background-color: #3e5a3e; border: 1px solid #4f734f; color: #ffffff; }
QListWidget#TagWall { background-color: #1a1a1a; padding: 15px; }
QListWidget#TagWall::item { background-color: #2d2d2d; border: 1px solid #444; border-radius: 8px; color: #eeeeee; }
QListWidget#TagWall::item:hover { background-color: #3d3d3d; border: 1px solid #666; }
QListWidget#TagWall::item:selected { background-color: #3e5a3e; border: 1px solid #5c8a5c; color: #ffffff; }
QLineEdit, QTextEdit { background-color: #1a1a1a; border: 1px solid #333333; border-radius: 4px; padding: 6px; color: #eeeeee; }
QLineEdit:focus, QTextEdit:focus { border: 1px solid #3e5a3e; }
QPushButton { background-color: #333333; border: 1px solid #444444; border-radius: 4px; padding: 6px 15px; color: #eeeeee; }
QPushButton:hover { background-color: #404040; border: 1px solid #555555; }
QPushButton:pressed { background-color: #2a2a2a; }
QPushButton#ActionBtn { background-color: #e0e0e0; border: 1px solid #ffffff; font-weight: bold; color: #111111; }
QPushButton#ActionBtn:hover { background-color: #ffffff; }
QPushButton#DangerBtn { background-color: #8b3a3a; border: 1px solid #a54242; font-weight: bold; color: #ffffff; }
QPushButton#DangerBtn:hover { background-color: #a54242; }
QComboBox { background-color: #1a1a1a; border: 1px solid #333; border-radius: 4px; padding: 4px; color: #eee; }
QComboBox::drop-down { border: none; }
QSplitter::handle { background-color: #333333; margin: 0px 4px; }
QScrollBar:vertical { border: none; background: #1e1e1e; width: 12px; margin: 0px; }
QScrollBar::handle:vertical { background: #444444; min-height: 20px; border-radius: 6px; margin: 2px; }
QScrollBar::handle:vertical:hover { background: #555555; }
QScrollBar:horizontal { border: none; background: #1e1e1e; height: 12px; margin: 0px; }
QScrollBar::handle:horizontal { background: #444444; min-width: 20px; border-radius: 6px; margin: 2px; }
QScrollBar::handle:horizontal:hover { background: #555555; }
QLabel#StatusBar { color: #888888; font-size: 11px; padding-top: 4px; }
QTabWidget::pane { border: 1px solid #333333; border-radius: 4px; top: -1px; }
QTabBar::tab { background: #1a1a1a; border: 1px solid #333333; padding: 8px 20px; border-top-left-radius: 4px; border-top-right-radius: 4px; margin-right: 2px; color: #888888; }
QTabBar::tab:selected { background: #232323; border-bottom-color: #232323; color: #ffffff; font-weight: bold; }
QTabBar::tab:hover:!selected { background: #2a2a2a; color: #cccccc; }
QDialog { background-color: #2b2b2b; }
QMenu { background-color: #2b2b2b; color: #eeeeee; border: 1px solid #444444; }
QMenu::item { padding: 6px 25px 6px 20px; }
QMenu::item:selected { background-color: #3e5a3e; }
QLabel#DropArea { border: 2px dashed #555555; border-radius: 8px; background-color: #1e1e1e; color: #888888; margin-top: 5px; margin-bottom: 5px;}
QLabel#DropArea:hover { border: 2px dashed #888888; background-color: #252525; }
QGroupBox { border: 1px solid #444444; border-radius: 6px; margin-top: 10px; padding-top: 15px; }
QGroupBox::title { subcontrol-origin: margin; subcontrol-position: top left; padding: 0 5px; color: #aaaaaa; }
QProgressBar { border: 1px solid #444; border-radius: 4px; text-align: center; background-color: #1e1e1e; color: white; }
QProgressBar::chunk { background-color: #3e5a3e; border-radius: 3px; }
QRadioButton { spacing: 8px; background-color: transparent; outline: none; }
QRadioButton::indicator { width: 14px; height: 14px; border-radius: 8px; border: 2px solid #777777; background-color: #2b2b2b; }
QRadioButton::indicator:hover { border: 2px solid #aaaaaa; background-color: #383838; }
QRadioButton::indicator:checked { border: 4px solid #4f734f; background-color: #ffffff; }

/* 水印 Label 专用样式 */
QLabel#WatermarkLabel { color: #aaaaaa; font-size: 13px; font-weight: bold; padding: 5px; background-color: transparent; }
"""

LIGHT_THEME_QSS = """
QWidget { background-color: #f3f3f3; color: #333333; font-family: "Segoe UI", "Microsoft YaHei", sans-serif; font-size: 13px; }
QListWidget { background-color: #ffffff; border: 1px solid #dcdcdc; border-radius: 6px; padding: 5px; outline: none; }
QListWidget::item { border-radius: 4px; margin: 2px; color: #222222; }
QListWidget::item:hover { background-color: #e8e8e8; }
QListWidget::item:selected { background-color: #4a6a4a; border: 1px solid #3e5a3e; color: #ffffff; }
QListWidget#TagWall { background-color: #f9f9f9; padding: 15px; }
QListWidget#TagWall::item { background-color: #ffffff; border: 1px solid #cccccc; border-radius: 8px; color: #222222; }
QListWidget#TagWall::item:hover { background-color: #f0f0f0; border: 1px solid #aaaaaa; }
QListWidget#TagWall::item:selected { background-color: #4a6a4a; border: 1px solid #3e5a3e; color: #ffffff; }
QLineEdit, QTextEdit { background-color: #ffffff; border: 1px solid #cccccc; border-radius: 4px; padding: 6px; color: #333333; }
QLineEdit:focus, QTextEdit:focus { border: 1px solid #4a6a4a; }
QPushButton { background-color: #e0e0e0; border: 1px solid #b0b0b0; border-radius: 4px; padding: 6px 15px; color: #333333; }
QPushButton:hover { background-color: #d0d0d0; border: 1px solid #999999; }
QPushButton:pressed { background-color: #c0c0c0; }
QPushButton#ActionBtn { background-color: #111111; border: 1px solid #000000; font-weight: bold; color: #ffffff; }
QPushButton#ActionBtn:hover { background-color: #333333; }
QPushButton#DangerBtn { background-color: #c95c5c; border: 1px solid #b34e4e; font-weight: bold; color: #ffffff; }
QPushButton#DangerBtn:hover { background-color: #df6868; }
QComboBox { background-color: #ffffff; border: 1px solid #cccccc; border-radius: 4px; padding: 4px; color: #333333; }
QComboBox::drop-down { border: none; }
QSplitter::handle { background-color: #dcdcdc; margin: 0px 4px; }
QScrollBar:vertical { border: none; background: #f3f3f3; width: 12px; margin: 0px; }
QScrollBar::handle:vertical { background: #b0b0b0; min-height: 20px; border-radius: 6px; margin: 2px; }
QScrollBar::handle:vertical:hover { background: #909090; }
QScrollBar:horizontal { border: none; background: #f3f3f3; height: 12px; margin: 0px; }
QScrollBar::handle:horizontal { background: #b0b0b0; min-width: 20px; border-radius: 6px; margin: 2px; }
QScrollBar::handle:horizontal:hover { background: #909090; }
QLabel#StatusBar { color: #666666; font-size: 11px; padding-top: 4px; }
QTabWidget::pane { border: 1px solid #cccccc; border-radius: 4px; top: -1px; background: #f3f3f3; }
QTabBar::tab { background: #e0e0e0; border: 1px solid #cccccc; padding: 8px 20px; border-top-left-radius: 4px; border-top-right-radius: 4px; margin-right: 2px; color: #666666; }
QTabBar::tab:selected { background: #f3f3f3; border-bottom-color: #f3f3f3; color: #222222; font-weight: bold; }
QTabBar::tab:hover:!selected { background: #ebebeb; color: #444444; }
QDialog { background-color: #f9f9f9; }
QMenu { background-color: #ffffff; color: #333333; border: 1px solid #cccccc; }
QMenu::item { padding: 6px 25px 6px 20px; }
QMenu::item:selected { background-color: #4a6a4a; color: white; }
QLabel#DropArea { border: 2px dashed #cccccc; border-radius: 8px; background-color: #ffffff; color: #666666; margin-top: 5px; margin-bottom: 5px;}
QLabel#DropArea:hover { border: 2px dashed #999999; background-color: #f9f9f9; }
QGroupBox { border: 1px solid #cccccc; border-radius: 6px; margin-top: 10px; padding-top: 15px; }
QGroupBox::title { subcontrol-origin: margin; subcontrol-position: top left; padding: 0 5px; color: #666666; }
QProgressBar { border: 1px solid #ccc; border-radius: 4px; text-align: center; background-color: #ffffff; color: black; }
QProgressBar::chunk { background-color: #4a6a4a; border-radius: 3px; }
QRadioButton { spacing: 8px; background-color: transparent; outline: none; }
QRadioButton::indicator { width: 14px; height: 14px; border-radius: 8px; border: 2px solid #aaaaaa; background-color: #ffffff; }
QRadioButton::indicator:hover { border: 2px solid #777777; background-color: #f0f0f0; }
QRadioButton::indicator:checked { border: 4px solid #4a6a4a; background-color: #ffffff; }

/* 水印 Label 专用样式 */
QLabel#WatermarkLabel { color: #888888; font-size: 13px; font-weight: bold; padding: 5px; background-color: transparent; }
"""

# ==========================================
# 工具与组件类
# ==========================================
class FileCopyWorker(QtCore.QThread):
    progress_updated = QtCore.Signal(int, int, str)
    finished = QtCore.Signal(int, list, str) 

    def __init__(self, file_paths, target_dir):
        super(FileCopyWorker, self).__init__()
        self.file_paths = file_paths
        self.target_dir = target_dir

    def run(self):
        success_count = 0
        failed_files = []
        total = len(self.file_paths)
        for i, fpath in enumerate(self.file_paths):
            if not os.path.isfile(fpath): continue
            fname = os.path.basename(fpath)
            self.progress_updated.emit(i+1, total, f"正在导入: {fname}")
            _, ext = os.path.splitext(fpath)
            ext_lower = ext.lower()
            if ext_lower not in ALLOWED_UPLOAD_EXTENSIONS:
                failed_files.append(f"❌ {fname} - 不支持的文件格式")
                continue
            file_size = os.path.getsize(fpath)
            if ext_lower in {'.mp4', '.mov', '.mxf', '.webm', '.avi', '.mkv', '.flv', '.wmv', '.m4v'}: max_size, size_limit_name = MAX_VIDEO_SIZE, "2GB"
            elif ext_lower in {'.jpg', '.jpeg', '.png', '.exr', '.tif', '.tiff', '.webp', '.tga', '.bmp', '.gif'}: max_size, size_limit_name = MAX_IMAGE_SIZE, "50MB"
            else: max_size, size_limit_name = MAX_UPLOAD_FILE_SIZE, "500MB"
            
            if file_size > max_size:
                failed_files.append(f"❌ {fname} - 文件过大 (限制 {size_limit_name})")
                continue
            
            target_path = os.path.join(self.target_dir, fname).replace("\\", "/")
            if os.path.exists(target_path):
                base, ext_final = os.path.splitext(fname)
                counter = 1
                while os.path.exists(os.path.join(self.target_dir, f"{base}_{counter}{ext_final}").replace("\\", "/")): counter += 1
                target_path = os.path.join(self.target_dir, f"{base}_{counter}{ext_final}").replace("\\", "/")
            try:
                shutil.copy2(fpath, target_path)
                success_count += 1
            except Exception as e: failed_files.append(f"❌ {fname} - {str(e)[:40]}")
        self.finished.emit(success_count, failed_files, self.target_dir)

class MaterialDropArea(QtWidgets.QLabel):
    files_dropped = QtCore.Signal(list)
    def __init__(self):
        super(MaterialDropArea, self).__init__()
        self.setAlignment(QtCore.Qt.AlignCenter)
        self.setText("📥 点击选择文件，或将素材（图片/视频/文本）拖拽到此处快速导入")
        self.setObjectName("DropArea")
        self.setAcceptDrops(True)
        self.setCursor(QtCore.Qt.PointingHandCursor)
        self.setFixedHeight(60)
    def dragEnterEvent(self, event):
        if event.mimeData().hasUrls(): event.acceptProposedAction()
        else: event.ignore()
    def dragMoveEvent(self, event):
        if event.mimeData().hasUrls(): event.acceptProposedAction()
        else: event.ignore()
    def dropEvent(self, event):
        if event.mimeData().hasUrls():
            urls = [url.toLocalFile() for url in event.mimeData().urls() if url.isLocalFile()]
            if urls: self.files_dropped.emit(urls)
            event.acceptProposedAction()
        else: event.ignore()
    def mousePressEvent(self, event):
        if event.button() == QtCore.Qt.LeftButton:
            files, _ = QtWidgets.QFileDialog.getOpenFileNames(self, "选择要导入的素材", "", "All Files (*.*)")
            if files: self.files_dropped.emit(files)

class ImageDropLabel(QtWidgets.QLabel):
    file_dropped = QtCore.Signal(str)
    def __init__(self):
        super(ImageDropLabel, self).__init__()
        self.setAlignment(QtCore.Qt.AlignCenter)
        self.setText("\n\nUpload your image file\nDrag and drop or click to select\n\n[ ↑ Select File ]\n\n")
        self.setObjectName("DropArea")
        self.setAcceptDrops(True)
        self.setCursor(QtCore.Qt.PointingHandCursor)
        self.current_image_path = None
    def dragEnterEvent(self, event):
        if event.mimeData().hasUrls():
            url = event.mimeData().urls()[0].toLocalFile()
            if url.lower().endswith(('.png', '.jpg', '.jpeg', '.webp', '.bmp')):
                event.acceptProposedAction(); return
        event.ignore()
    def dragMoveEvent(self, event):
        if event.mimeData().hasUrls():
            url = event.mimeData().urls()[0].toLocalFile()
            if url.lower().endswith(('.png', '.jpg', '.jpeg', '.webp', '.bmp')):
                event.acceptProposedAction(); return
        event.ignore()
    def dropEvent(self, event):
        if event.mimeData().hasUrls():
            url = event.mimeData().urls()[0].toLocalFile()
            self.set_image(url)
            event.acceptProposedAction()
    def mousePressEvent(self, event):
        if event.button() == QtCore.Qt.LeftButton:
            file_path, _ = QtWidgets.QFileDialog.getOpenFileName(self, "选择图片", "", "Images (*.png *.jpg *.jpeg *.webp *.bmp)")
            if file_path: self.set_image(file_path)
    def set_image(self, file_path):
        self.current_image_path = file_path
        pixmap = QtGui.QPixmap(file_path)
        if not pixmap.isNull():
            scaled_pixmap = pixmap.scaled(self.width(), self.height() - 10, QtCore.Qt.KeepAspectRatio, QtCore.Qt.SmoothTransformation)
            self.setPixmap(scaled_pixmap)
        self.file_dropped.emit(file_path)

class DragDropPathEdit(QtWidgets.QLineEdit):
    path_dropped = QtCore.Signal(str)
    def __init__(self, parent=None):
        super(DragDropPathEdit, self).__init__(parent)
        self.setAcceptDrops(True)
    def dragEnterEvent(self, event):
        if event.mimeData().hasUrls(): event.acceptProposedAction()
        else: super(DragDropPathEdit, self).dragEnterEvent(event)
    def dragMoveEvent(self, event):
        if event.mimeData().hasUrls(): event.acceptProposedAction()
        else: super(DragDropPathEdit, self).dragMoveEvent(event)
    def dropEvent(self, event):
        if event.mimeData().hasUrls():
            urls = event.mimeData().urls()
            if urls:
                local_path = urls[0].toLocalFile()
                if os.path.isdir(local_path):
                    self.setText(local_path)
                    self.path_dropped.emit(local_path)
            event.acceptProposedAction()
        else: super(DragDropPathEdit, self).dropEvent(event)

class PromptDetailDialog(QtWidgets.QDialog):
    def __init__(self, tag_name, prompt_content, delete_callback, parent=None):
        super(PromptDetailDialog, self).__init__(parent)
        self.setWindowTitle(f"🏷️ {tag_name}")
        self.resize(500, 350)
        self.tag_name = tag_name
        self.delete_callback = delete_callback
        
        layout = QtWidgets.QVBoxLayout(self)
        self.text_edit = QtWidgets.QTextEdit()
        self.text_edit.setPlainText(prompt_content)
        self.text_edit.setReadOnly(True)
        layout.addWidget(self.text_edit)
        
        btn_layout = QtWidgets.QHBoxLayout()
        btn_copy = QtWidgets.QPushButton("📋 一键复制提示词")
        btn_copy.setObjectName("ActionBtn")
        btn_copy.clicked.connect(self.copy_to_clipboard)
        
        btn_delete = QtWidgets.QPushButton("🗑️ 删除该标签")
        btn_delete.setObjectName("DangerBtn")
        btn_delete.clicked.connect(self.delete_tag)
        
        btn_layout.addWidget(btn_copy)
        btn_layout.addStretch()
        btn_layout.addWidget(btn_delete)
        layout.addLayout(btn_layout)

    def copy_to_clipboard(self, *args):
        QtWidgets.QApplication.clipboard().setText(self.text_edit.toPlainText())
        self.accept()

    def delete_tag(self, *args):
        reply = QtWidgets.QMessageBox.question(self, '确认删除', f"确定要删除标签 '{self.tag_name}' 吗？", 
                                               QtWidgets.QMessageBox.Yes | QtWidgets.QMessageBox.No, QtWidgets.QMessageBox.No)
        if reply == QtWidgets.QMessageBox.Yes:
            self.delete_callback(self.tag_name)
            self.accept()

# ====== 自定义新建墙弹窗 ======
class NewWallDialog(QtWidgets.QDialog):
    def __init__(self, primary_dir, parent=None):
        super(NewWallDialog, self).__init__(parent)
        self.setWindowTitle("新建标签墙")
        self.resize(450, 220)
        layout = QtWidgets.QVBoxLayout(self)

        layout.addWidget(QtWidgets.QLabel("<b>1. 标签墙名称:</b>"))
        self.name_input = QtWidgets.QLineEdit()
        self.name_input.setPlaceholderText("输入标签墙名称...")
        layout.addWidget(self.name_input)

        layout.addWidget(QtWidgets.QLabel("<br><b>2. 保存位置 (独立 JSON 文件):</b>"))
        self.radio_primary = QtWidgets.QRadioButton(f"共享主目录 (推荐，便于同步)\n→ {primary_dir}")
        self.radio_primary.setChecked(True)
        self.radio_custom = QtWidgets.QRadioButton("自定义私有路径")

        self.custom_path_layout = QtWidgets.QHBoxLayout()
        self.path_input = QtWidgets.QLineEdit()
        self.path_input.setPlaceholderText("选择存放配置的文件夹或具体的 JSON 文件...")
        self.path_input.setEnabled(False)
        self.btn_browse = QtWidgets.QPushButton("浏览...")
        self.btn_browse.setEnabled(False)
        self.btn_browse.clicked.connect(self.browse_path) 
        self.custom_path_layout.addWidget(self.path_input)
        self.custom_path_layout.addWidget(self.btn_browse)

        self.radio_custom.toggled.connect(self.path_input.setEnabled)
        self.radio_custom.toggled.connect(self.btn_browse.setEnabled)

        layout.addWidget(self.radio_primary)
        layout.addWidget(self.radio_custom)
        layout.addLayout(self.custom_path_layout)

        btn_layout = QtWidgets.QHBoxLayout()
        btn_ok = QtWidgets.QPushButton("确定创建")
        btn_ok.setObjectName("ActionBtn")
        btn_ok.clicked.connect(self.validate_and_accept) 
        btn_cancel = QtWidgets.QPushButton("取消")
        btn_cancel.clicked.connect(self.reject) 
        
        btn_layout.addStretch()
        btn_layout.addWidget(btn_cancel)
        btn_layout.addWidget(btn_ok)
        layout.addLayout(btn_layout)

    def browse_path(self, *args):
        path, _ = QtWidgets.QFileDialog.getSaveFileName(
            self, "选择保存路径", 
            f"{self.name_input.text() or 'new_wall'}.json", 
            "JSON Files (*.json)"
        )
        if path: self.path_input.setText(path)

    def validate_and_accept(self, *args):
        name = self.name_input.text().strip()
        if not name:
            QtWidgets.QMessageBox.warning(self, "错误", "必须填写标签墙名称！")
            return
        if self.radio_custom.isChecked() and not self.path_input.text().strip():
            QtWidgets.QMessageBox.warning(self, "错误", "必须选择自定义路径！")
            return
        self.accept()

    def get_result(self):
        return {
            "name": self.name_input.text().strip(),
            "is_custom": self.radio_custom.isChecked(),
            "custom_path": self.path_input.text().strip().replace("\\", "/")
        }

class UploadConfirmDialog(QtWidgets.QDialog):
    def __init__(self, file_paths, default_dir, parent=None):
        super(UploadConfirmDialog, self).__init__(parent)
        self.setWindowTitle("📥 外部素材导入")
        self.resize(450, 150)
        self.file_paths = file_paths
        self.selected_dir = default_dir

        layout = QtWidgets.QVBoxLayout(self)
        info_label = QtWidgets.QLabel(f"检测到拖入了 <b>{len(file_paths)}</b> 个文件。<br>请选择要保存到的本地目录：")
        layout.addWidget(info_label)

        path_layout = QtWidgets.QHBoxLayout()
        self.path_edit = QtWidgets.QLineEdit(self.selected_dir)
        btn_browse = QtWidgets.QPushButton("📂 浏览...")
        btn_browse.clicked.connect(self.browse_folder)
        path_layout.addWidget(self.path_edit)
        path_layout.addWidget(btn_browse)
        layout.addLayout(path_layout)

        btn_layout = QtWidgets.QHBoxLayout()
        btn_cancel = QtWidgets.QPushButton("取消")
        btn_cancel.clicked.connect(self.reject)
        self.btn_confirm = QtWidgets.QPushButton("🚀 确认导入")
        self.btn_confirm.setObjectName("ActionBtn")
        self.btn_confirm.clicked.connect(self.accept)

        btn_layout.addStretch()
        btn_layout.addWidget(btn_cancel)
        btn_layout.addWidget(self.btn_confirm)
        layout.addLayout(btn_layout)

    def browse_folder(self, *args):
        dir_path = QtWidgets.QFileDialog.getExistingDirectory(self, "选择保存目录", self.path_edit.text())
        if dir_path: self.path_edit.setText(dir_path)
    def get_target_dir(self): return self.path_edit.text().replace("\\", "/")

class HoverPreviewWidget(QtWidgets.QLabel):
    def __init__(self):
        super(HoverPreviewWidget, self).__init__()
        self.setWindowFlags(QtCore.Qt.ToolTip | QtCore.Qt.FramelessWindowHint | QtCore.Qt.WindowStaysOnTopHint)
        self.setStyleSheet("background: #121212; border: 1px solid #444444; border-radius: 6px;")
        self.setFixedSize(800, 450)
        self.movie = None
    def show_preview(self, gif_path, jpg_path, pos):
        if self.movie: self.movie.stop(); self.movie.deleteLater(); self.movie = None
        self.clear()
        if os.path.exists(gif_path):
            self.movie = QtGui.QMovie(gif_path)
            self.movie.setScaledSize(self.size())
            self.setMovie(self.movie)
            self.movie.start()
        elif os.path.exists(jpg_path):
            pixmap = QtGui.QPixmap(jpg_path)
            if not pixmap.isNull():
                scaled_pixmap = pixmap.scaled(self.size(), QtCore.Qt.KeepAspectRatio, QtCore.Qt.SmoothTransformation)
                self.setPixmap(scaled_pixmap)
                self.setAlignment(QtCore.Qt.AlignCenter)
        else: return
        screen_rect = None
        try:
            screen = QtGui.QGuiApplication.screenAt(pos)
            if not screen: screen = QtGui.QGuiApplication.primaryScreen()
            screen_rect = screen.availableGeometry()
        except Exception:
            try: screen_rect = QtWidgets.QApplication.desktop().availableGeometry(pos)
            except: screen_rect = QtCore.QRect(0, 0, 1920, 1080) 
        w, h = self.width(), self.height()
        target_x = pos.x() + 15
        target_y = pos.y() - h - 15
        if target_y < screen_rect.top(): 
            target_y = pos.y() + 25 
            if target_y + h > screen_rect.bottom(): target_y = screen_rect.bottom() - h - 10 
        if target_x + w > screen_rect.right(): 
            target_x = pos.x() - w - 15 
            if target_x < screen_rect.left(): target_x = screen_rect.left() + 10 
        self.move(target_x, target_y)
        self.show()
    def stop(self):
        if self.movie: self.movie.stop(); self.movie.deleteLater(); self.movie = None
        self.clear(); self.hide()

class DragDropViewport(QtWidgets.QListWidget):
    files_dropped = QtCore.Signal(list)
    delete_requested = QtCore.Signal()
    def __init__(self, parent=None):
        super(DragDropViewport, self).__init__(parent)
        self.start_pos = None
        self.preview_window = None
        self.setAcceptDrops(True)
        self.setDragDropMode(QtWidgets.QAbstractItemView.NoDragDrop)
        self.setViewMode(QtWidgets.QListWidget.IconMode)
        self.setIconSize(QtCore.QSize(130, 90))
        self.setGridSize(QtCore.QSize(160, 150))
        self.setResizeMode(QtWidgets.QListWidget.Adjust)
        self.setMovement(QtWidgets.QListWidget.Static)
        self.setWordWrap(True)
        self.setMouseTracking(True)
    def keyPressEvent(self, event):
        if event.key() == QtCore.Qt.Key_Delete: self.delete_requested.emit()
        else: super(DragDropViewport, self).keyPressEvent(event)
    def leaveEvent(self, event):
        if self.preview_window: self.preview_window.stop()
        super(DragDropViewport, self).leaveEvent(event)
    def mouseMoveEvent(self, event):
        item = self.itemAt(event.pos())
        if not item and self.preview_window: self.preview_window.stop()
        if not self.start_pos or not (event.buttons() & QtCore.Qt.LeftButton):
            super(DragDropViewport, self).mouseMoveEvent(event); return
        if (event.pos() - self.start_pos).manhattanLength() < QtWidgets.QApplication.startDragDistance(): return
        if not item: return
        ipath = item.data(QtCore.Qt.UserRole + 1)
        if not ipath: return
        drag = QtGui.QDrag(self)
        mime_data = QtCore.QMimeData()
        mime_data.setUrls([QtCore.QUrl.fromLocalFile(ipath)])
        mime_data.setText(ipath)
        drag.setMimeData(mime_data)
        icon = item.icon()
        if not icon.isNull():
            drag.setPixmap(icon.pixmap(120, 80))
            drag.setHotSpot(QtCore.QPoint(60, 40))
        if hasattr(drag, 'exec_'): drag.exec_(QtCore.Qt.CopyAction)
        else: drag.exec(QtCore.Qt.CopyAction)
        self.start_pos = None
    def mousePressEvent(self, event):
        if event.button() == QtCore.Qt.LeftButton: self.start_pos = event.pos()
        super(DragDropViewport, self).mousePressEvent(event)
    def dragEnterEvent(self, event):
        if event.mimeData().hasUrls(): event.acceptProposedAction()
        else: event.ignore()
    def dragMoveEvent(self, event):
        if event.mimeData().hasUrls(): event.acceptProposedAction()
        else: event.ignore()
    def dropEvent(self, event):
        if event.mimeData().hasUrls():
            urls = [url.toLocalFile() for url in event.mimeData().urls() if url.isLocalFile()]
            if urls: self.files_dropped.emit(urls)
            event.acceptProposedAction()
        else: event.ignore()

class TagWallListWidget(QtWidgets.QListWidget):
    scaleChanged = QtCore.Signal(int) 
    def __init__(self, current_scale=100, parent=None):
        super(TagWallListWidget, self).__init__(parent)
        self.current_scale = current_scale
        self._is_panning = False
        self._pan_start_pos = QtCore.QPoint()
        
        self.setSelectionMode(QtWidgets.QAbstractItemView.ExtendedSelection)
        self.setEditTriggers(QtWidgets.QAbstractItemView.NoEditTriggers)
        
        self.setViewMode(QtWidgets.QListWidget.IconMode)
        self.setMovement(QtWidgets.QListWidget.Static)
        self.setIconSize(QtCore.QSize(0, 0))
        self.setTextElideMode(QtCore.Qt.ElideNone)
        self.setResizeMode(QtWidgets.QListWidget.Adjust)
        self.setWordWrap(True)
        self.setSpacing(12) 
        self.update_grid_size()
    def update_grid_size(self):
        scale_factor = self.current_scale / 100.0
        new_width = int(220 * scale_factor)
        new_height = int(80 * scale_factor)
        self.setGridSize(QtCore.QSize(new_width, new_height))
    def wheelEvent(self, event):
        if event.modifiers() == QtCore.Qt.ControlModifier:
            delta = event.angleDelta().y()
            if delta > 0: self.current_scale += 10
            else: self.current_scale -= 10
            self.current_scale = max(50, min(self.current_scale, 250))
            self.update_grid_size()
            self.scaleChanged.emit(self.current_scale) 
            event.accept() 
        else: super(TagWallListWidget, self).wheelEvent(event)
    def mousePressEvent(self, event):
        if event.button() == QtCore.Qt.MiddleButton:
            self._is_panning = True
            self._pan_start_pos = event.pos()
            self.viewport().setCursor(QtCore.Qt.ClosedHandCursor)
            event.accept()
        else: super(TagWallListWidget, self).mousePressEvent(event)
    def mouseMoveEvent(self, event):
        if self._is_panning:
            delta = event.pos() - self._pan_start_pos
            self.horizontalScrollBar().setValue(self.horizontalScrollBar().value() - delta.x())
            self.verticalScrollBar().setValue(self.verticalScrollBar().value() - delta.y())
            self._pan_start_pos = event.pos()
            event.accept()
        else: super(TagWallListWidget, self).mouseMoveEvent(event)
    def mouseReleaseEvent(self, event):
        if event.button() == QtCore.Qt.MiddleButton:
            self._is_panning = False
            self.viewport().unsetCursor()
            event.accept()
        else: super(TagWallListWidget, self).mouseReleaseEvent(event)


# ==========================================
# 主程序界面：Prompt Browsertool
# ==========================================
class PromptBrowsertool(QtWidgets.QWidget):
    def __init__(self):
        super(PromptBrowsertool, self).__init__()
        self.setWindowTitle("Prompt Browsertool - 提示词与素材管理器")
        
        self.resize(1200, 750) 
        self.setMinimumSize(800, 600)

        self.tag_clipboard = {"action": None, "source_group": "", "items": {}}
        self.config_file = os.path.join(os.path.expanduser("~"), ".prompt_browsertool_config.json").replace("\\", "/")
        self.cache_dir = os.path.join(os.path.expanduser("~"), ".prompt_browser_cache").replace("\\", "/")
        if not os.path.exists(self.cache_dir): os.makedirs(self.cache_dir)
        
        self.folder_data_cache = {} 
        self.loaded_walls = {} 
        self.ffmpeg_path = self.get_ffmpeg_path()
        self.settings = self.load_settings()
        
        self.load_all_walls()
        
        self.preview_window = HoverPreviewWidget() 
        self.current_scan_path = "" 
        self.copy_worker = None
        
        self.init_ui()
        
        saved_theme_index = self.settings.get("theme", 0)
        self.theme_combo.setCurrentIndex(saved_theme_index)
        self.apply_theme(saved_theme_index)
        
        last_path = self.settings.get("last_path", "C:/")
        if os.path.isdir(last_path): self.start_scan(last_path)

    def get_ffmpeg_path(self):
        try:
            ffmpeg_in_path = shutil.which("ffmpeg")
            if ffmpeg_in_path: return ffmpeg_in_path
        except: pass
        resource_path = get_resource_path("ffmpeg/ffmpeg.exe" if sys.platform == "win32" else "ffmpeg/ffmpeg")
        if os.path.exists(resource_path): return resource_path
        return "ffmpeg"

    # ==========================================
    # 核心数据读写层
    # ==========================================
    def load_settings(self):
        default_wall_dir = os.path.join(os.path.expanduser("~"), "PromptBrowserTags").replace("\\", "/")
        default_settings = {
            "bookmarks": [], "last_path": "C:/", "theme": 0, 
            "primary_wall_dir": default_wall_dir,
            "custom_walls": {}, 
            "pinned_tags": [], 
            "tag_scale": 100, "api_url": "https://api.openai.com/v1/chat/completions",
            "api_key": "", "api_model": "gpt-4o-mini", "api_key_stored": False
        }

        if os.path.exists(self.config_file):
            try:
                with open(self.config_file, "r", encoding="utf-8") as f:
                    settings = json.load(f)
                    
                    for key, default_value in default_settings.items():
                        if key not in settings: settings[key] = default_value
                            
                    if "prompt_groups" in settings or "prompt_tags" in settings:
                        os.makedirs(settings["primary_wall_dir"], exist_ok=True)
                        
                        legacy_groups = settings.pop("prompt_groups", {})
                        legacy_tags = settings.pop("prompt_tags", None)
                        if legacy_tags and "默认标签墙" not in legacy_groups:
                            legacy_groups["默认标签墙"] = legacy_tags
                            
                        for w_name, w_tags in legacy_groups.items():
                            w_path = os.path.join(settings["primary_wall_dir"], f"{w_name}.json").replace("\\", "/")
                            if not os.path.exists(w_path): 
                                with open(w_path, "w", encoding="utf-8") as wf:
                                    json.dump(w_tags, wf, indent=4, ensure_ascii=False)
                            
                    if settings.get("api_key_stored"):
                        api_key = SecretManager.get_secret("PromptBrowsertool", "api_key")
                        if api_key: settings["api_key"] = api_key
                        
                    return settings
            except Exception as e:
                backup_file = self.config_file + ".bak"
                try:
                    shutil.copy2(self.config_file, backup_file)
                    print(f"配置文件解析失败 ({e})。已备份至: {backup_file}")
                except: pass
        
        return default_settings

    def save_settings(self):
        if hasattr(self, 'path_edit'): self.settings["last_path"] = self.path_edit.text()
        temp_file = self.config_file + ".tmp"
        try:
            with open(temp_file, "w", encoding="utf-8") as f:
                json.dump(self.settings, f, indent=4, ensure_ascii=False)
                f.flush()
                os.fsync(f.fileno())
            os.replace(temp_file, self.config_file)
        except Exception as e:
            print(f"❌ 配置文件保存失败: {e}")
            if os.path.exists(temp_file):
                try: os.remove(temp_file)
                except: pass

    def load_all_walls(self):
        self.loaded_walls = {}
        p_dir = self.settings.get("primary_wall_dir", "")
        
        if p_dir and not os.path.exists(p_dir):
            try: os.makedirs(p_dir)
            except: pass
            
        if os.path.isdir(p_dir):
            for fname in os.listdir(p_dir):
                if fname.lower().endswith(".json"):
                    w_name = fname[:-5]
                    fpath = os.path.join(p_dir, fname).replace("\\", "/")
                    try:
                        with open(fpath, "r", encoding="utf-8") as f:
                            self.loaded_walls[w_name] = {"tags": json.load(f), "path": fpath, "is_custom": False}
                    except Exception as e: print(f"加载墙失败 {fname}: {e}")
                        
        customs = self.settings.get("custom_walls", {})
        invalid_customs = []
        for w_name, fpath in customs.items():
            if os.path.exists(fpath):
                try:
                    with open(fpath, "r", encoding="utf-8") as f:
                        self.loaded_walls[w_name] = {"tags": json.load(f), "path": fpath, "is_custom": True}
                except: pass
            else:
                invalid_customs.append(w_name)
                
        for inv in invalid_customs:
            del self.settings["custom_walls"][inv]
        if invalid_customs: self.save_settings()

    def save_wall_data(self, wall_name):
        if wall_name in self.loaded_walls:
            w_info = self.loaded_walls[wall_name]
            try:
                with open(w_info["path"], "w", encoding="utf-8") as f:
                    json.dump(w_info["tags"], f, indent=4, ensure_ascii=False)
            except Exception as e:
                QtWidgets.QMessageBox.warning(self, "保存失败", f"无法写入实体文件:\n{w_info['path']}\n请检查权限或网络映射状态。\n{e}")

    def apply_theme(self, index):
        theme_map = {
            0: DARK_THEME_QSS,
            1: LIGHT_THEME_QSS
        }
        self.setStyleSheet(theme_map.get(index, DARK_THEME_QSS))
        self.settings["theme"] = index
        self.save_settings()

    def _safe_exec(self, dialog_or_menu, pos=None):
        if hasattr(dialog_or_menu, 'exec_'):
            return dialog_or_menu.exec_(pos) if pos else dialog_or_menu.exec_()
        else:
            return dialog_or_menu.exec(pos) if pos else dialog_or_menu.exec()

    def init_ui(self):
        main_layout = QtWidgets.QVBoxLayout(self)
        main_layout.setContentsMargins(10, 10, 10, 10) 
        
        top_bar = QtWidgets.QHBoxLayout()
        top_bar.addStretch()
        
        top_bar.addWidget(QtWidgets.QLabel("🎨 主题:"))
        self.theme_combo = QtWidgets.QComboBox()
        self.theme_combo.addItems([
            "专业暗色 (Dark)", 
            "清爽亮色 (Light)"
        ])
        self.theme_combo.currentIndexChanged.connect(self.apply_theme)
        top_bar.addWidget(self.theme_combo)
        
        main_layout.addLayout(top_bar)

        self.tabs = QtWidgets.QTabWidget()
        main_layout.addWidget(self.tabs)

        self.tab_browser = QtWidgets.QWidget()
        self.init_browser_tab()
        self.tabs.addTab(self.tab_browser, "🎨 视效素材浏览器")

        self.tab_prompts = QtWidgets.QWidget()
        self.init_prompts_tab()
        self.tabs.addTab(self.tab_prompts, "📝 常用提示词图鉴")
        
        self.tab_img2prompt = QtWidgets.QWidget()
        self.init_img2prompt_tab()
        self.tabs.addTab(self.tab_img2prompt, "👁️ 识图反推提示词")

        # --- 水印放置在界面最下方 ---
        watermark_layout = QtWidgets.QHBoxLayout()
        watermark_label = QtWidgets.QLabel("优化和建议@ 785735560@qq.com    抖音：不抽烤烟（ai版）")
        watermark_label.setObjectName("WatermarkLabel")
        watermark_layout.addWidget(watermark_label)
        watermark_layout.addStretch() 
        main_layout.addLayout(watermark_layout)

    # ==========================================
    # 视效浏览器 UI
    # ==========================================
    def init_browser_tab(self):
        layout = QtWidgets.QHBoxLayout(self.tab_browser)
        layout.setContentsMargins(5, 5, 5, 5)
        splitter = QtWidgets.QSplitter(QtCore.Qt.Horizontal)
        splitter.setHandleWidth(2)
        
        left_widget = QtWidgets.QWidget()
        left_panel = QtWidgets.QVBoxLayout(left_widget)
        left_panel.setContentsMargins(0, 0, 0, 0)
        title_label = QtWidgets.QLabel("📂 素材分类目录")
        title_label.setStyleSheet("font-weight: bold; margin-bottom: 5px;")
        left_panel.addWidget(title_label)
        
        self.bookmark_list = QtWidgets.QListWidget()
        self.bookmark_list.addItems(self.settings.get("bookmarks", []))
        self.bookmark_list.itemClicked.connect(lambda it: self.start_scan(it.text()))
        self.bookmark_list.setContextMenuPolicy(QtCore.Qt.CustomContextMenu)
        self.bookmark_list.customContextMenuRequested.connect(self.bookmark_menu)
        left_panel.addWidget(self.bookmark_list)
        
        btn_add_cur = QtWidgets.QPushButton("+ 设为分类")
        btn_add_cur.setObjectName("ActionBtn") 
        btn_add_cur.clicked.connect(self.add_current_to_bookmarks) 
        left_panel.addWidget(btn_add_cur)
        
        btn_refresh = QtWidgets.QPushButton("⟳ 强行刷新缓存")
        btn_refresh.clicked.connect(lambda *args: self.start_scan(self.path_edit.text(), force=True))
        left_panel.addWidget(btn_refresh)
        
        right_widget = QtWidgets.QWidget()
        right_panel = QtWidgets.QVBoxLayout(right_widget)
        right_panel.setContentsMargins(0, 0, 0, 0)
        nav_layout = QtWidgets.QHBoxLayout()
        btn_up = QtWidgets.QPushButton("↑ 返回上级")
        btn_up.clicked.connect(self.go_up)
        
        self.path_edit = DragDropPathEdit()
        self.path_edit.setPlaceholderText("在此处输入路径或拖拽文件夹跳转...")
        self.path_edit.returnPressed.connect(lambda *args: self.start_scan(self.path_edit.text()))
        self.path_edit.path_dropped.connect(self.start_scan)
        
        nav_layout.addWidget(btn_up)
        nav_layout.addWidget(self.path_edit)
        right_panel.addLayout(nav_layout)
        
        self.material_drop_area = MaterialDropArea()
        self.material_drop_area.files_dropped.connect(self.handle_external_files_dropped)
        right_panel.addWidget(self.material_drop_area)
        
        self.list_widget = DragDropViewport()
        self.list_widget.preview_window = self.preview_window
        self.list_widget.setContextMenuPolicy(QtCore.Qt.CustomContextMenu)
        self.list_widget.customContextMenuRequested.connect(self.item_context_menu)
        self.list_widget.itemEntered.connect(self.on_mouse_enter_item)
        self.list_widget.itemDoubleClicked.connect(self.on_item_double_clicked)
        
        self.list_widget.files_dropped.connect(self.handle_external_files_dropped)
        self.list_widget.delete_requested.connect(self.delete_material_item)
        
        right_panel.addWidget(self.list_widget)
        
        status_layout = QtWidgets.QHBoxLayout()
        self.status_label = QtWidgets.QLabel("Ready")
        self.status_label.setObjectName("StatusBar")
        self.progress_bar = QtWidgets.QProgressBar()
        self.progress_bar.setFixedHeight(14)
        self.progress_bar.setVisible(False)
        self.progress_bar.setTextVisible(False)
        
        status_layout.addWidget(self.status_label)
        status_layout.addStretch()
        status_layout.addWidget(self.progress_bar)
        right_panel.addLayout(status_layout)
        
        splitter.addWidget(left_widget)
        splitter.addWidget(right_widget)
        splitter.setStretchFactor(0, 1)
        splitter.setStretchFactor(1, 4)
        splitter.setSizes([200, 1000]) 
        layout.addWidget(splitter)

    # ==========================================
    # 素材管理逻辑 
    # ==========================================
    def delete_material_item(self, item=None):
        if not item:
            selected = self.list_widget.selectedItems()
            if not selected: return
            item = selected[0]
            
        itype = item.data(QtCore.Qt.UserRole)
        if itype == "DIR": return

        ipath = item.data(QtCore.Qt.UserRole + 1)
        dir_name = os.path.dirname(ipath)
        base_name, ext = os.path.splitext(os.path.basename(ipath))
        old_txt_path = os.path.join(dir_name, base_name + ".txt").replace("\\", "/")

        reply = QtWidgets.QMessageBox.question(
            self, "确认删除", f"确定要删除素材 '{base_name}{ext}' 及其对应的提示词文件吗？", 
            QtWidgets.QMessageBox.Yes | QtWidgets.QMessageBox.No, QtWidgets.QMessageBox.No
        )
        if reply == QtWidgets.QMessageBox.Yes:
            try:
                os.remove(ipath)
                txt_deleted_msg = ""
                if os.path.exists(old_txt_path):
                    os.remove(old_txt_path)
                    txt_deleted_msg = " 及对应 TXT 提示词文档"
                    
                phash = hashlib.md5(ipath.encode('utf-8')).hexdigest()
                jpg_cache = os.path.join(self.cache_dir, phash + ".jpg").replace("\\", "/")
                gif_cache = os.path.join(self.cache_dir, phash + ".gif").replace("\\", "/")
                if os.path.exists(jpg_cache): os.remove(jpg_cache)
                if os.path.exists(gif_cache): os.remove(gif_cache)
                
                self.update_status(f"🗑️ 成功删除素材{txt_deleted_msg}: {base_name}")
                self.start_scan(self.path_edit.text(), force=True) 
            except Exception as e:
                QtWidgets.QMessageBox.warning(self, "删除失败", f"系统拒绝了删除请求:\n{e}")

    def handle_external_files_dropped(self, file_paths):
        current_dir = self.path_edit.text()
        if not os.path.isdir(current_dir):
            current_dir = self.settings.get("last_path", "C:/")

        dialog = UploadConfirmDialog(file_paths, current_dir, self)
        res = self._safe_exec(dialog)
        
        if res == QtWidgets.QDialog.Accepted:
            target_dir = dialog.get_target_dir()
            is_safe, error_msg = PathValidator.is_path_safe(target_dir)
            if not is_safe:
                QtWidgets.QMessageBox.warning(self, "路径验证失败", error_msg)
                return
            
            if not os.path.exists(target_dir):
                try: os.makedirs(target_dir)
                except Exception as e:
                    QtWidgets.QMessageBox.warning(self, "错误", f"无法创建目录:\n{e}")
                    return

            self.list_widget.setEnabled(False)
            self.progress_bar.setVisible(True)
            self.progress_bar.setMaximum(len(file_paths))
            self.progress_bar.setValue(0)
            
            self.copy_worker = FileCopyWorker(file_paths, target_dir)
            self.copy_worker.progress_updated.connect(self._on_copy_progress)
            self.copy_worker.finished.connect(self._on_copy_finished)
            self.copy_worker.start()

    @QtCore.Slot(int, int, str)
    def _on_copy_progress(self, current, total, text):
        self.progress_bar.setValue(current)
        self.update_status(f"[{current}/{total}] {text}")

    @QtCore.Slot(int, list, str)
    def _on_copy_finished(self, success_count, failed_files, target_dir):
        self.progress_bar.setVisible(False)
        self.list_widget.setEnabled(True)
        if target_dir not in self.settings["bookmarks"]:
            self.settings["bookmarks"].append(target_dir)
            self.bookmark_list.addItem(target_dir)
            self.save_settings()

        msg = f"✅ 成功导入 {success_count} 个文件"
        if failed_files:
            msg += f"\n\n⚠️ {len(failed_files)} 个文件失败:\n" + "\n".join(failed_files[:5])
            if len(failed_files) > 5: msg += f"\n... 还有 {len(failed_files)-5} 个"
        
        self.update_status(msg.split("\n")[0])
        if failed_files: QtWidgets.QMessageBox.information(self, "导入结果", msg)
        self.start_scan(target_dir, force=True)

    def item_context_menu(self, pos):
        item = self.list_widget.itemAt(pos)
        menu = QtWidgets.QMenu()
        
        if not item:
            refresh_action = menu.addAction("⟳ 刷新当前目录")
            open_dir_action = menu.addAction("📂 在资源管理器中打开当前目录")
            action = self._safe_exec(menu, self.list_widget.mapToGlobal(pos))
            if action == refresh_action:
                self.start_scan(self.path_edit.text(), force=True)
            elif action == open_dir_action:
                current_dir = self.path_edit.text()
                if os.path.isdir(current_dir): open_with_default_app(current_dir)
            return

        itype = item.data(QtCore.Qt.UserRole)
        ipath = item.data(QtCore.Qt.UserRole + 1)
        
        if itype == "DIR":
            add_action = menu.addAction("⭐ 添加到左侧分类目录")
            open_folder = menu.addAction("📂 在资源管理器中打开")
            action = self._safe_exec(menu, self.list_widget.mapToGlobal(pos))
            if action == add_action:
                if ipath not in self.settings["bookmarks"]:
                    self.settings["bookmarks"].append(ipath)
                    self.bookmark_list.addItem(ipath)
                    self.save_settings()
            elif action == open_folder:
                open_with_default_app(ipath)
        else:
            copy_txt_action = menu.addAction("📋 复制对应 TXT 提示词")
            edit_txt_action = menu.addAction("📝 创建/编辑对应 TXT 提示词")
            rename_action = menu.addAction("✏️ 重命名素材与提示词") 
            delete_action = menu.addAction("🗑️ 删除素材与提示词 (Del)") 
            menu.addSeparator()
            open_folder = menu.addAction("📂 在资源管理器中打开定位")
            
            action = self._safe_exec(menu, self.list_widget.mapToGlobal(pos))
            
            dir_name = os.path.dirname(ipath)
            base_name, ext = os.path.splitext(os.path.basename(ipath))
            old_txt_path = os.path.join(dir_name, base_name + ".txt").replace("\\", "/")

            if action == copy_txt_action:
                if os.path.exists(old_txt_path):
                    try:
                        with open(old_txt_path, "r", encoding="utf-8") as f:
                            content = f.read()
                        QtWidgets.QApplication.clipboard().setText(content)
                        self.update_status(f"✅ 提示词已静默复制到剪贴板: {os.path.basename(old_txt_path)}")
                    except Exception as e:
                        QtWidgets.QMessageBox.warning(self, "错误", f"无法读取 TXT 文件:\n{e}")
                else:
                    QtWidgets.QMessageBox.warning(self, "提示", "未找到与该素材同名的 TXT 文件。")
            
            elif action == edit_txt_action:
                if not os.path.exists(old_txt_path):
                    try:
                        with open(old_txt_path, "w", encoding="utf-8") as f:
                            f.write("") 
                        self.update_status(f"✨ 已自动创建空白提示词文件: {os.path.basename(old_txt_path)}")
                    except Exception as e:
                        QtWidgets.QMessageBox.warning(self, "创建失败", f"无法创建TXT文件:\n{e}")
                        return
                open_with_default_app(old_txt_path)

            elif action == rename_action:
                new_name, ok = QtWidgets.QInputDialog.getText(
                    self, "重命名素材", "请输入新的文件名称 (无需填写后缀名):", 
                    QtWidgets.QLineEdit.Normal, base_name
                )
                
                if ok and new_name and new_name != base_name:
                    new_media_path = os.path.join(dir_name, new_name + ext).replace("\\", "/")
                    new_txt_path = os.path.join(dir_name, new_name + ".txt").replace("\\", "/")
                    
                    if os.path.exists(new_media_path) or os.path.exists(new_txt_path):
                        QtWidgets.QMessageBox.warning(self, "重命名冲突", f"名称为 '{new_name}' 的素材或文本已存在！")
                        return
                    
                    try:
                        os.rename(ipath, new_media_path)
                        txt_renamed_msg = ""
                        if os.path.exists(old_txt_path):
                            os.rename(old_txt_path, new_txt_path)
                            txt_renamed_msg = " 及对应 TXT 提示词文档"
                        self.update_status(f"✅ 成功重命名素材{txt_renamed_msg}: {new_name}")
                        self.start_scan(self.path_edit.text(), force=True)
                    except Exception as e:
                        QtWidgets.QMessageBox.warning(self, "重命名失败", f"系统拒绝了重命名请求:\n{e}")

            elif action == delete_action:
                self.delete_material_item(item)

            elif action == open_folder:
                open_with_default_app(dir_name)

    def add_current_to_bookmarks(self, *args):
        path = self.path_edit.text()
        if path and path not in self.settings["bookmarks"]:
            self.settings["bookmarks"].append(path)
            self.bookmark_list.addItem(path)
            self.save_settings()

    def go_up(self, *args):
        parent = os.path.dirname(self.path_edit.text().rstrip('/\\'))
        if os.path.isdir(parent): self.start_scan(parent)

    # ==========================================
    # 提示词词库 UI 与 逻辑
    # ==========================================
    def init_prompts_tab(self):
        layout = QtWidgets.QHBoxLayout(self.tab_prompts)
        layout.setContentsMargins(5, 5, 5, 5)
        splitter = QtWidgets.QSplitter(QtCore.Qt.Horizontal)
        splitter.setHandleWidth(2)
        
        left_widget = QtWidgets.QWidget()
        left_panel = QtWidgets.QVBoxLayout(left_widget)
        left_panel.setContentsMargins(0, 0, 0, 0)
        left_panel.addWidget(QtWidgets.QLabel("<b>📌 录入新提示词 (默认保存到当前激活墙)</b>"))
        self.prompt_name_input = QtWidgets.QLineEdit()
        self.prompt_name_input.setPlaceholderText("给这个提示词起个名字，例如: 科幻霓虹打光...")
        left_panel.addWidget(self.prompt_name_input)
        self.prompt_text_input = QtWidgets.QTextEdit()
        self.prompt_text_input.setPlaceholderText("在此处粘贴完整的提示词、负面提示词或起手式框架...")
        left_panel.addWidget(self.prompt_text_input)
        
        btn_save_prompt = QtWidgets.QPushButton("💾 保存到当前标签墙")
        btn_save_prompt.setObjectName("ActionBtn")
        btn_save_prompt.clicked.connect(self.save_new_prompt)
        left_panel.addWidget(btn_save_prompt)
        
        io_layout = QtWidgets.QHBoxLayout()
        btn_import = QtWidgets.QPushButton("📥 导入外部标签库")
        btn_import.clicked.connect(self.import_prompt_tags)
        btn_export = QtWidgets.QPushButton("📤 导出当前标签墙")
        btn_export.clicked.connect(self.export_prompt_tags)
        io_layout.addWidget(btn_import)
        io_layout.addWidget(btn_export)
        left_panel.addLayout(io_layout)
        
        right_widget = QtWidgets.QWidget()
        right_panel = QtWidgets.QVBoxLayout(right_widget)
        right_panel.setContentsMargins(0, 0, 0, 0)
        
        header_layout = QtWidgets.QHBoxLayout()
        header_label = QtWidgets.QLabel("<b>🏷️ 我的分类标签墙</b> (🖱️双/单击查看 | 🖱️右键菜单 | ⌨️Ctrl多选)")
        
        btn_set_dir = QtWidgets.QPushButton("⚙️ 设定共享主目录")
        btn_set_dir.clicked.connect(self.set_primary_wall_dir)
        
        btn_backup = QtWidgets.QPushButton("📦 一键备份所有墙")
        btn_backup.clicked.connect(self.backup_all_walls)
        
        btn_add_wall = QtWidgets.QPushButton("+ 新建墙")
        btn_add_wall.clicked.connect(self.add_new_wall) 
        
        header_layout.addWidget(header_label)
        header_layout.addStretch()
        header_layout.addWidget(btn_set_dir)
        header_layout.addWidget(btn_backup)
        header_layout.addWidget(btn_add_wall)
        right_panel.addLayout(header_layout)

        self.wall_tabs = QtWidgets.QTabWidget()
        self.wall_tabs.tabBar().setContextMenuPolicy(QtCore.Qt.CustomContextMenu)
        self.wall_tabs.tabBar().customContextMenuRequested.connect(self.wall_tab_context_menu)
        right_panel.addWidget(self.wall_tabs)
        
        splitter.addWidget(left_widget)
        splitter.addWidget(right_widget)
        splitter.setStretchFactor(0, 1)
        splitter.setStretchFactor(1, 2)
        splitter.setSizes([350, 850])
        layout.addWidget(splitter)
        
        self.refresh_prompt_tags_ui()

    def set_primary_wall_dir(self, *args):
        curr_dir = self.settings.get("primary_wall_dir", "")
        new_dir = QtWidgets.QFileDialog.getExistingDirectory(self, "选择主标签库/服务器共享目录", curr_dir)
        if new_dir:
            self.settings["primary_wall_dir"] = new_dir.replace("\\", "/")
            self.save_settings()
            self.load_all_walls()
            self.refresh_prompt_tags_ui()
            QtWidgets.QMessageBox.information(self, "成功", f"主共享目录已切换至:\n{new_dir}\n\n已自动加载该目录下的所有墙配置。")

    def add_new_wall(self, *args):
        try:
            p_dir = self.settings.get("primary_wall_dir", "")
            dialog = NewWallDialog(p_dir, self)
            res = dialog.exec_() if hasattr(dialog, 'exec_') else dialog.exec()
            
            if res == QtWidgets.QDialog.Accepted or res == 1:
                result = dialog.get_result()
                new_name = result["name"]
                
                if new_name in self.loaded_walls:
                    QtWidgets.QMessageBox.warning(self, "名称冲突", f"已存在名为「{new_name}」的墙！")
                    return
                    
                if result["is_custom"]:
                    target_path = result["custom_path"]
                    if not target_path.lower().endswith(".json"): target_path += ".json"
                    is_custom = True
                else:
                    target_path = os.path.join(p_dir, f"{new_name}.json").replace("\\", "/")
                    is_custom = False
                    
                self.loaded_walls[new_name] = {"tags": {}, "path": target_path, "is_custom": is_custom}
                self.save_wall_data(new_name)
                
                if is_custom:
                    if "custom_walls" not in self.settings: self.settings["custom_walls"] = {}
                    self.settings["custom_walls"][new_name] = target_path
                    self.save_settings()
                    
                self.refresh_prompt_tags_ui()
                self.wall_tabs.setCurrentIndex(self.wall_tabs.count() - 1)
        except Exception as e:
            QtWidgets.QMessageBox.critical(self, "弹窗错误", f"调出新建墙弹窗失败:\n{e}")

    def backup_all_walls(self, *args):
        if not self.loaded_walls:
            QtWidgets.QMessageBox.warning(self, "提示", "当前没有加载任何标签墙，无法备份。")
            return
            
        default_backup_dir = self.settings.get("last_path", os.path.expanduser("~"))
        export_dir = QtWidgets.QFileDialog.getExistingDirectory(self, "选择你要保存所有备份的文件夹", default_backup_dir)
        
        if not export_dir: return
        export_dir = export_dir.replace("\\", "/")
        
        success_count = 0
        try:
            for wall_name, w_info in self.loaded_walls.items():
                tags = w_info["tags"]
                file_path = os.path.join(export_dir, f"backup_{wall_name}.json").replace("\\", "/")
                with open(file_path, "w", encoding="utf-8") as f:
                    json.dump(tags, f, indent=4, ensure_ascii=False)
                success_count += 1
                
            QtWidgets.QMessageBox.information(self, "一键备份成功", f"太棒了！已成功将 {success_count} 个标签墙分别导出到了:\n{export_dir}")
            self.update_status(f"✅ 成功备份 {success_count} 个标签墙。")
        except Exception as e:
            QtWidgets.QMessageBox.warning(self, "备份出错", f"打包备份时发生错误，请检查磁盘权限:\n{e}")

    def wall_tab_context_menu(self, pos):
        index = self.wall_tabs.tabBar().tabAt(pos)
        if index < 0: return
        wall_name = self.wall_tabs.tabText(index).replace("🔒 ", "")
        
        menu = QtWidgets.QMenu()
        open_dir_action = menu.addAction(f"📂 打开配置所在目录")
        rename_action = menu.addAction(f"✏️ 重命名墙并修改物理文件名")
        menu.addSeparator()
        delete_action = menu.addAction(f"🗑️ 删除墙: {wall_name}")
        
        action = self._safe_exec(menu, self.wall_tabs.tabBar().mapToGlobal(pos))
        
        if action == open_dir_action:
            if wall_name in self.loaded_walls:
                w_path = self.loaded_walls[wall_name]["path"]
                open_with_default_app(os.path.dirname(w_path))
                
        elif action == rename_action:
            new_name, ok = QtWidgets.QInputDialog.getText(
                self, "重命名墙", "请输入新的名称 (同时会自动重命名对应的 JSON 文件):", QtWidgets.QLineEdit.Normal, wall_name
            )
            if ok and new_name and new_name != wall_name:
                if new_name in self.loaded_walls:
                    QtWidgets.QMessageBox.warning(self, "名称冲突", f"已存在名为「{new_name}」的墙！")
                    return
                    
                w_info = self.loaded_walls[wall_name]
                old_path = w_info["path"]
                new_path = os.path.join(os.path.dirname(old_path), f"{new_name}.json").replace("\\", "/")
                
                try:
                    if os.path.exists(old_path): os.rename(old_path, new_path)
                except Exception as e:
                    QtWidgets.QMessageBox.warning(self, "重命名失败", f"无法重命名物理文件:\n{e}")
                    return
                    
                w_info["path"] = new_path
                new_loaded = {}
                for k, v in self.loaded_walls.items():
                    if k == wall_name: new_loaded[new_name] = w_info
                    else: new_loaded[k] = v
                self.loaded_walls = new_loaded
                
                if w_info["is_custom"]:
                    del self.settings["custom_walls"][wall_name]
                    self.settings["custom_walls"][new_name] = new_path
                    self.save_settings()
                    
                self.refresh_prompt_tags_ui()
                
        elif action == delete_action:
            w_info = self.loaded_walls.get(wall_name)
            if not w_info: return
            msg = f"操作墙: 【{wall_name}】\n路径: {w_info['path']}\n\n[Yes] 彻底删除该 JSON 文件\n[No] 仅取消挂载引用 (文件保留)\n[Cancel] 取消操作"
            reply = QtWidgets.QMessageBox.question(
                self, "移除确认", msg, QtWidgets.QMessageBox.Yes | QtWidgets.QMessageBox.No | QtWidgets.QMessageBox.Cancel, QtWidgets.QMessageBox.Cancel
            )
            if reply == QtWidgets.QMessageBox.Cancel: return
            
            if reply == QtWidgets.QMessageBox.Yes:
                try:
                    if os.path.exists(w_info["path"]): os.remove(w_info["path"])
                except Exception as e:
                    QtWidgets.QMessageBox.warning(self, "删除失败", f"无法删除物理文件，可能被占用:\n{e}")
                    return
            
            if w_info["is_custom"] and wall_name in self.settings.get("custom_walls", {}):
                del self.settings["custom_walls"][wall_name]
                self.save_settings()
                
            del self.loaded_walls[wall_name]
            self.refresh_prompt_tags_ui()

    def get_current_wall_name(self):
        index = self.wall_tabs.currentIndex()
        if index >= 0: return self.wall_tabs.tabText(index)
        return None

    def import_prompt_tags(self, *args):
        file_path, _ = QtWidgets.QFileDialog.getOpenFileName(self, "选择标签库文件", "", "JSON Files (*.json)")
        if not file_path: return
        try:
            with open(file_path, "r", encoding="utf-8") as f: imported_tags = json.load(f)
            if not isinstance(imported_tags, dict): raise ValueError("文件格式不正确，预期是JSON字典。")

            wall_name = "导入的标签库"
            counter = 1
            while wall_name in self.loaded_walls:
                wall_name = f"导入的标签库 ({counter})"
                counter += 1
                
            p_dir = self.settings.get("primary_wall_dir", "")
            target_path = os.path.join(p_dir, f"{wall_name}.json").replace("\\", "/")
            
            self.loaded_walls[wall_name] = {"tags": imported_tags, "path": target_path, "is_custom": False}
            self.save_wall_data(wall_name)
            self.refresh_prompt_tags_ui()
            
            for i in range(self.wall_tabs.count()):
                if self.wall_tabs.tabText(i) == wall_name:
                    self.wall_tabs.setCurrentIndex(i); break
                    
            QtWidgets.QMessageBox.information(self, "成功", f"成功导入 {len(imported_tags)} 个标签至新建的主共享墙【{wall_name}】！")
        except Exception as e: QtWidgets.QMessageBox.warning(self, "导入失败", f"无法解析文件:\n{e}")

    def export_prompt_tags(self, *args):
        current_wall = self.get_current_wall_name()
        if not current_wall: return
        current_wall = current_wall.replace("🔒 ", "")
        tags = self.loaded_walls[current_wall]["tags"]
        if not tags: return QtWidgets.QMessageBox.warning(self, "提示", "当前标签墙为空，没有可导出的数据。")

        file_path, _ = QtWidgets.QFileDialog.getSaveFileName(self, "保存标签库", f"exported_{current_wall}.json", "JSON Files (*.json)")
        if not file_path: return
        try:
            with open(file_path, "w", encoding="utf-8") as f: json.dump(tags, f, indent=4, ensure_ascii=False)
            QtWidgets.QMessageBox.information(self, "成功", f"导出了墙【{current_wall}】中的 {len(tags)} 个标签！")
        except Exception as e: QtWidgets.QMessageBox.warning(self, "导出失败", f"无法保存文件:\n{e}")

    def update_tag_fonts_and_save(self, new_scale_value):
        scale = new_scale_value / 100.0
        new_font_size = max(6, int(11 * scale))
        new_width, new_height = int(220 * scale), int(80 * scale)
        for i in range(self.wall_tabs.count()):
            wall_widget = self.wall_tabs.widget(i)
            for j in range(wall_widget.count()):
                item = wall_widget.item(j)
                font = item.font(); font.setPointSize(new_font_size); item.setFont(font)
                item.setSizeHint(QtCore.QSize(new_width - 15, new_height - 15))
            wall_widget.doItemsLayout()
        self.settings["tag_scale"] = new_scale_value
        self.save_settings()

    def save_new_prompt(self, *args):
        current_wall = self.get_current_wall_name()
        if not current_wall: return QtWidgets.QMessageBox.warning(self, "提示", "当前没有可用的标签墙！")
        current_wall = current_wall.replace("🔒 ", "")    
            
        name = self.prompt_name_input.text().strip()
        content = self.prompt_text_input.toPlainText().strip()
        if not name or not content: return QtWidgets.QMessageBox.warning(self, "提示", "名称和内容都不能为空！")
            
        if name in self.loaded_walls[current_wall]["tags"]:
            reply = QtWidgets.QMessageBox.question(
                self, "⚠️ 发现重名标签", f"当前墙中已经存在名为「{name}」的提示词。\n你要覆盖替换掉旧内容吗？", 
                QtWidgets.QMessageBox.Yes | QtWidgets.QMessageBox.No, QtWidgets.QMessageBox.No
            )
            if reply == QtWidgets.QMessageBox.No: return 
                
        self.loaded_walls[current_wall]["tags"][name] = content
        self.save_wall_data(current_wall)
        
        self.prompt_name_input.clear()
        self.prompt_text_input.clear()
        self.refresh_prompt_tags_ui()
        self.update_status(f"标签 [{name}] 已实时保存到物理文件 [{current_wall}.json]")

    def refresh_prompt_tags_ui(self):
        current_wall_name = self.get_current_wall_name()
        self.wall_tabs.clear()
        pinned_tags = self.settings.get("pinned_tags", [])
        
        scale = self.settings.get("tag_scale", 100) / 100.0
        font_size = max(6, int(11 * scale))
        new_width, new_height = int(220 * scale), int(80 * scale)
        
        for wall_name, w_info in self.loaded_walls.items():
            wall_widget = TagWallListWidget(current_scale=self.settings.get("tag_scale", 100))
            wall_widget.setObjectName("TagWall")
            wall_widget.setGridSize(QtCore.QSize(new_width, new_height))
            
            wall_widget.scaleChanged.connect(self.update_tag_fonts_and_save)
            
            # --- 智能多选组合修复：同时绑定单击和双击，且彻底放弃 Lambda ---
            wall_widget.itemClicked.connect(self.on_prompt_tag_clicked)
            wall_widget.itemDoubleClicked.connect(self.on_prompt_tag_double_clicked)
            
            wall_widget.setContextMenuPolicy(QtCore.Qt.CustomContextMenu)
            wall_widget.customContextMenuRequested.connect(self.prompt_tags_context_menu)
            
            for name in w_info["tags"].keys():
                display_text = f"📌 {name}" if name in pinned_tags else name
                item = QtWidgets.QListWidgetItem(display_text)
                
                # 安全存储真实名称
                item.setData(QtCore.Qt.UserRole, str(name)) 
                item.setTextAlignment(QtCore.Qt.AlignCenter)
                item.setToolTip(f"单击或双击查看详情并复制")
                
                font = QtGui.QFont(); font.setPointSize(font_size); font.setBold(True)
                item.setFont(font)
                item.setSizeHint(QtCore.QSize(new_width - 15, new_height - 15))
                wall_widget.addItem(item)
                
            display_wall = f"🔒 {wall_name}" if w_info["is_custom"] else wall_name
            self.wall_tabs.addTab(wall_widget, display_wall)
            
        if current_wall_name:
            for i in range(self.wall_tabs.count()):
                if self.wall_tabs.tabText(i).replace("🔒 ", "") == current_wall_name.replace("🔒 ", ""):
                    self.wall_tabs.setCurrentIndex(i); break

    # ==========================================
    # 彻底修复且兼顾多选逻辑的面板调出机制
    # ==========================================
    def on_prompt_tag_clicked(self, item):
        # 智能检测：如果按住了 Ctrl 或 Shift，则判定为用户正在进行多选，不弹出面板！
        modifiers = QtWidgets.QApplication.keyboardModifiers()
        if modifiers & (QtCore.Qt.ControlModifier | QtCore.Qt.ShiftModifier):
            return 
        self._open_tag_detail(item)

    def on_prompt_tag_double_clicked(self, item):
        # 双击无条件弹出面板
        self._open_tag_detail(item)
        
    def _open_tag_detail(self, item):
        try:
            current_wall = self.get_current_wall_name()
            if not current_wall: return
            current_wall = current_wall.replace("🔒 ", "")
            
            raw_tag = item.data(QtCore.Qt.UserRole)
            if not raw_tag: return
            tag_name = str(raw_tag)
            
            prompt_content = str(self.loaded_walls.get(current_wall, {}).get("tags", {}).get(tag_name, ""))
            
            def delete_cb(t_name, w_name=current_wall):
                self.delete_prompt_tag(t_name, w_name)
                
            dialog = PromptDetailDialog(tag_name, prompt_content, delete_cb, self)
            self._safe_exec(dialog)
        except Exception as e:
            print(f"Error opening tag detail: {e}")

    def delete_prompt_tag(self, tag_name, explicit_wall_name):
        if explicit_wall_name and tag_name in self.loaded_walls.get(explicit_wall_name, {}).get("tags", {}):
            del self.loaded_walls[explicit_wall_name]["tags"][tag_name]
            self.save_wall_data(explicit_wall_name)
            self.refresh_prompt_tags_ui()

    def prompt_tags_context_menu(self, pos):
        current_wall = self.get_current_wall_name().replace("🔒 ", "")
        if not current_wall: return
        
        current_widget = self.wall_tabs.currentWidget()
        selected_items = current_widget.selectedItems()
        menu = QtWidgets.QMenu()
        
        if selected_items:
            count = len(selected_items)
            copy_action = menu.addAction(f"📋 复制选中的 {count} 个标签")
            cut_action = menu.addAction(f"✂️ 剪切选中的 {count} 个标签")
            export_action = menu.addAction(f"📤 导出选中的 {count} 个标签")
            menu.addSeparator()
            
            if count == 1:
                tag_name = str(selected_items[0].data(QtCore.Qt.UserRole))
                is_pinned = tag_name in self.settings.get("pinned_tags", [])
                pin_action_text = "📌 取消置顶" if is_pinned else "📌 全局置顶该标签"
                pin_action = menu.addAction(pin_action_text)
                rename_action = menu.addAction("✏️ 重命名该标签")
                menu.addSeparator()
            else: pin_action = rename_action = None
                
            delete_action = menu.addAction(f"🗑️ 批量删除")
            
            action = self._safe_exec(menu, current_widget.mapToGlobal(pos))
            
            if action == copy_action or action == cut_action:
                self.tag_clipboard["action"] = "copy" if action == copy_action else "cut"
                self.tag_clipboard["source_group"] = current_wall
                self.tag_clipboard["items"] = {}
                for item in selected_items:
                    name = str(item.data(QtCore.Qt.UserRole))
                    content = self.loaded_walls[current_wall]["tags"].get(name, "")
                    self.tag_clipboard["items"][name] = content
                op_name = "复制" if action == copy_action else "剪切"
                self.update_status(f"✂️ 已将 {count} 个标签{op_name}到内部剪贴板。可以切换到其他墙粘贴。")
            
            elif action == export_action:
                self._execute_export_selected(selected_items, current_wall)
                
            elif action == delete_action:
                reply = QtWidgets.QMessageBox.question(
                    self, "批量删除", f"确定要彻底删除选中的 {count} 个标签吗？", 
                    QtWidgets.QMessageBox.Yes | QtWidgets.QMessageBox.No, QtWidgets.QMessageBox.No
                )
                if reply == QtWidgets.QMessageBox.Yes:
                    for item in selected_items:
                        name = str(item.data(QtCore.Qt.UserRole))
                        if name in self.loaded_walls[current_wall]["tags"]:
                            del self.loaded_walls[current_wall]["tags"][name]
                    self.save_wall_data(current_wall)
                    self.refresh_prompt_tags_ui()
                    
            elif count == 1:
                if action == pin_action: self.toggle_pin_prompt_tag(tag_name, current_wall)
                elif action == rename_action: self.rename_prompt_tag(tag_name, current_wall)
                    
        else:
            cb_count = len(self.tag_clipboard.get("items", {}))
            paste_action = menu.addAction(f"📋 粘贴剪贴板中的 {cb_count} 个标签") if cb_count > 0 else None
            if paste_action: menu.addSeparator()
            refresh_action = menu.addAction("⟳ 从硬盘重新读取该墙数据")
            
            action = self._safe_exec(menu, current_widget.mapToGlobal(pos))
            
            if paste_action and action == paste_action: self._execute_paste(current_wall)
            elif action == refresh_action:
                self.load_all_walls()
                self.refresh_prompt_tags_ui()
                self.update_status(f"✅ 已从物理文件重新拉取 {current_wall} 最新数据。")

    def _execute_export_selected(self, selected_items, current_wall):
        if not selected_items: return
        file_path, _ = QtWidgets.QFileDialog.getSaveFileName(
            self, "导出选中的标签", f"exported_tags_{current_wall}.json", "JSON Files (*.json)"
        )
        if not file_path: return
        export_data = {}
        for item in selected_items:
            name = str(item.data(QtCore.Qt.UserRole))
            export_data[name] = self.loaded_walls[current_wall]["tags"].get(name, "")
        try:
            with open(file_path, "w", encoding="utf-8") as f:
                json.dump(export_data, f, indent=4, ensure_ascii=False)
            QtWidgets.QMessageBox.information(self, "成功", f"成功导出了 {len(export_data)} 个标签！")
            self.update_status(f"✅ 成功导出 {len(export_data)} 个标签到 {os.path.basename(file_path)}")
        except Exception as e: QtWidgets.QMessageBox.warning(self, "导出失败", f"无法保存文件:\n{e}")

    def _execute_paste(self, dest_wall):
        source_wall = self.tag_clipboard["source_group"]
        action_type = self.tag_clipboard["action"]
        pasted_count = 0
        
        for name, content in self.tag_clipboard["items"].items():
            target_name = name
            counter = 1
            while target_name in self.loaded_walls[dest_wall]["tags"]:
                target_name = f"{name}_copy{counter}"; counter += 1
            self.loaded_walls[dest_wall]["tags"][target_name] = content
            pasted_count += 1
            
        if action_type == "cut":
            if source_wall in self.loaded_walls:
                for name in self.tag_clipboard["items"].keys():
                    if name in self.loaded_walls[source_wall]["tags"]:
                        del self.loaded_walls[source_wall]["tags"][name]
                self.save_wall_data(source_wall)
            self.tag_clipboard = {"action": None, "source_group": "", "items": {}}
            
        self.save_wall_data(dest_wall)
        self.refresh_prompt_tags_ui()
        self.update_status(f"✅ 成功粘贴了 {pasted_count} 个标签到 {dest_wall}！")

    def toggle_pin_prompt_tag(self, tag_name, current_wall):
        pinned = self.settings.get("pinned_tags", [])
        if tag_name in pinned: pinned.remove(tag_name)
        else: pinned.insert(0, tag_name)
        self.settings["pinned_tags"] = pinned
        
        new_tags = {}
        for p_tag in pinned:
            if p_tag in self.loaded_walls[current_wall]["tags"]:
                new_tags[p_tag] = self.loaded_walls[current_wall]["tags"][p_tag]
        for k, v in self.loaded_walls[current_wall]["tags"].items():
            if k not in pinned: new_tags[k] = v
                
        self.loaded_walls[current_wall]["tags"] = new_tags
        self.save_wall_data(current_wall)
        self.save_settings()
        self.refresh_prompt_tags_ui()

    def rename_prompt_tag(self, old_name, current_wall):
        new_name, ok = QtWidgets.QInputDialog.getText(
            self, "重命名标签", "请输入新的标签名称:", QtWidgets.QLineEdit.Normal, old_name
        )
        if ok and new_name:
            new_name = new_name.strip()
            if not new_name or new_name == old_name: return
            if new_name in self.loaded_walls[current_wall]["tags"]:
                return QtWidgets.QMessageBox.warning(self, "重命名冲突", f"墙中已存在名为「{new_name}」的标签！")
                
            new_tags = {}
            for k, v in self.loaded_walls[current_wall]["tags"].items():
                if k == old_name: new_tags[new_name] = v 
                else: new_tags[k] = v
            self.loaded_walls[current_wall]["tags"] = new_tags
            
            pinned = self.settings.get("pinned_tags", [])
            if old_name in pinned:
                pinned[pinned.index(old_name)] = new_name
                self.settings["pinned_tags"] = pinned
                self.save_settings()
                
            self.save_wall_data(current_wall)
            self.refresh_prompt_tags_ui()

    # ==========================================
    # 识图反推提示词 API UI 与 逻辑
    # ==========================================
    def init_img2prompt_tab(self):
        main_layout = QtWidgets.QVBoxLayout(self.tab_img2prompt)
        main_layout.setAlignment(QtCore.Qt.AlignTop | QtCore.Qt.AlignHCenter)
        
        container = QtWidgets.QWidget()
        
        # ==== 解除宽度限制，适配小屏幕响应式 ====
        container.setMaximumWidth(850)
        container.setMinimumWidth(500)
        
        layout = QtWidgets.QVBoxLayout(container)
        layout.setSpacing(12)
        
        title = QtWidgets.QLabel("<h2 style='text-align: center; margin: 5px 0;'>👁️ 识图反推大模型配置面板</h2>")
        layout.addWidget(title)

        api_group = QtWidgets.QGroupBox("⚙️ API 连接设置 (系统级安全保存)")
        api_layout = QtWidgets.QGridLayout(api_group)
        
        api_layout.addWidget(QtWidgets.QLabel("Endpoint URL:"), 0, 0)
        self.api_url_input = QtWidgets.QLineEdit(self.settings.get("api_url", "https://api.openai.com/v1/chat/completions"))
        api_layout.addWidget(self.api_url_input, 0, 1)

        api_layout.addWidget(QtWidgets.QLabel("Model Name:"), 0, 2)
        self.api_model_input = QtWidgets.QLineEdit(self.settings.get("api_model", "gpt-4o-mini"))
        api_layout.addWidget(self.api_model_input, 0, 3)

        api_layout.addWidget(QtWidgets.QLabel("API Key:"), 1, 0)
        self.api_key_input = QtWidgets.QLineEdit(self.settings.get("api_key", ""))
        self.api_key_input.setEchoMode(QtWidgets.QLineEdit.PasswordEchoOnEdit)
        self.api_key_input.setPlaceholderText("填入您的授权密钥")
        api_layout.addWidget(self.api_key_input, 1, 1, 1, 3)

        btn_save_api = QtWidgets.QPushButton("💾 保存 API 配置")
        btn_save_api.clicked.connect(self.save_api_settings)
        api_layout.addWidget(btn_save_api, 2, 0, 1, 4)
        
        layout.addWidget(api_group)

        work_group = QtWidgets.QGroupBox("🖼️ 执行反推任务")
        work_layout = QtWidgets.QVBoxLayout(work_group)

        work_layout.addWidget(QtWidgets.QLabel("<b>说明或想法 (附加要求)</b>"))
        self.vlm_notes = QtWidgets.QTextEdit()
        self.vlm_notes.setFixedHeight(50)
        work_layout.addWidget(self.vlm_notes)
        
        work_layout.addWidget(QtWidgets.QLabel("<b>上传图像 (系统自动重采样以防 API 拒收或 OOM)</b>"))
        self.vlm_image_drop = ImageDropLabel()
        self.vlm_image_drop.setFixedHeight(180)
        work_layout.addWidget(self.vlm_image_drop)
        
        lang_layout = QtWidgets.QHBoxLayout()
        lang_layout.addWidget(QtWidgets.QLabel("<b>输出语言:</b>"))
        self.vlm_lang = QtWidgets.QComboBox()
        self.vlm_lang.addItems(["English (对出图模型最友好)", "中文 (Chinese)"])
        lang_layout.addWidget(self.vlm_lang)
        lang_layout.addStretch()
        work_layout.addLayout(lang_layout)
        
        work_layout.addWidget(QtWidgets.QLabel("<b>控制 JSON 结构模板 (只读)</b>"))
        self.vlm_template = QtWidgets.QTextEdit()
        self.vlm_template.setFixedHeight(140)
        
        default_json = """{\n  "subject": "Main subject and its specific photorealistic details",\n  "environment": "Setting, architectural structure, and industrial elements",\n  "lighting": "Lighting setup, e.g., rim lighting, cinematic shadows",\n  "camera": "Camera framing, shot size variation, and specific angles",\n  "sceneDescription": "Overall cinematic visual summary"\n}"""
        self.vlm_template.setPlainText(default_json)
        self.vlm_template.setReadOnly(True)
        work_layout.addWidget(self.vlm_template)
        
        self.btn_vlm_generate = QtWidgets.QPushButton("🚀 发送至大模型 (Generate)")
        self.btn_vlm_generate.setObjectName("ActionBtn")
        self.btn_vlm_generate.setFixedHeight(40)
        self.btn_vlm_generate.clicked.connect(self.run_vlm_inference)
        work_layout.addWidget(self.btn_vlm_generate)
        
        work_layout.addWidget(QtWidgets.QLabel("<b>分析结果 (JSON)</b>"))
        self.vlm_result = QtWidgets.QTextEdit()
        self.vlm_result.setPlaceholderText("等待大模型返回结果...")
        work_layout.addWidget(self.vlm_result)

        layout.addWidget(work_group)
        main_layout.addWidget(container)

    def save_api_settings(self, *args):
        self.settings["api_url"] = self.api_url_input.text().strip()
        self.settings["api_model"] = self.api_model_input.text().strip()
        api_key = self.api_key_input.text().strip()
        if api_key:
            SecretManager.save_secret("PromptBrowsertool", "api_key", api_key)
            self.settings["api_key_stored"] = True; self.settings["api_key"] = ""  
        else:
            SecretManager.delete_secret("PromptBrowsertool", "api_key")
            self.settings["api_key_stored"] = False; self.settings["api_key"] = ""
        self.save_settings()
        QtWidgets.QMessageBox.information(self, "成功", "API 设置已保存！(密钥已受到安全保护)")

    def run_vlm_inference(self, *args):
        image_path = self.vlm_image_drop.current_image_path
        if not image_path: return QtWidgets.QMessageBox.warning(self, "警告", "请先点击或拖拽上传一张图片！")
        self.save_api_settings()

        notes = self.vlm_notes.toPlainText()
        lang = self.vlm_lang.currentText()
        template = self.vlm_template.toPlainText()
        
        api_url = self.settings.get("api_url")
        api_key = self.settings.get("api_key", "")
        if not api_key: api_key = SecretManager.get_secret("PromptBrowsertool", "api_key") or ""
        model_name = self.settings.get("api_model")
        if not api_url or not model_name: return QtWidgets.QMessageBox.warning(self, "警告", "请确保已填写完整的 API URL 和 Model Name。")

        self.btn_vlm_generate.setEnabled(False)
        self.btn_vlm_generate.setText("⏳ API 请求中，请耐心等待返回...")
        self.vlm_result.clear()
        threading.Thread(target=self._vlm_worker, args=(image_path, notes, lang, template, api_url, api_key, model_name), daemon=True).start()

    def _vlm_worker(self, image_path, notes, lang, template, api_url, api_key, model_name):
        try:
            file_size = os.path.getsize(image_path)
            if file_size > MAX_IMAGE_SIZE:
                QtCore.QMetaObject.invokeMethod(self, "update_vlm_result", QtCore.Qt.QueuedConnection, QtCore.Q_ARG(str, f"❌ 图片过大 ({file_size/(1024*1024):.1f}MB)"))
                return
            img = QtGui.QImage(image_path)
            if not img.isNull():
                if img.width() > 2048 or img.height() > 2048:
                    img = img.scaled(2048, 2048, QtCore.Qt.KeepAspectRatio, QtCore.Qt.SmoothTransformation)
                byte_array = QtCore.QByteArray(); buffer = QtCore.QBuffer(byte_array)
                buffer.open(QtCore.QIODevice.WriteOnly); img.save(buffer, "JPEG", 85) 
                img_data = byte_array.data()
                if not isinstance(img_data, bytes): img_data = bytes(img_data)
                base64_image = base64.b64encode(img_data).decode('utf-8')
            else:
                with open(image_path, "rb") as image_file: base64_image = base64.b64encode(image_file.read()).decode('utf-8')
                
            prompt_text = f"Analyze the provided image and generate a structured description based STRICTLY on the following JSON schema:\n{template}\n\nUser Notes: {notes if notes else 'None'}\nLanguage requested: {lang}\n\nOutput ONLY valid JSON."
            payload = {"model": model_name, "messages": [{"role": "user", "content": [{"type": "text", "text": prompt_text}, {"type": "image_url", "image_url": {"url": f"data:image/jpeg;base64,{base64_image}"}}]}], "max_tokens": 1200}
            headers = {"Content-Type": "application/json", "Authorization": f"Bearer {api_key}"}
            
            data = json.dumps(payload).encode('utf-8')
            req = urllib.request.Request(api_url, data=data, headers=headers)
            with urllib.request.urlopen(req, timeout=90) as response:
                result = json.loads(response.read().decode('utf-8'))
                vlm_text = result['choices'][0]['message']['content']
            QtCore.QMetaObject.invokeMethod(self, "update_vlm_result", QtCore.Qt.QueuedConnection, QtCore.Q_ARG(str, vlm_text))
        except Exception as e:
            error_msg = f"API 请求失败。请检查您的 URL、API Key 或网络连接。\n\n详细信息:\n{str(e)}"
            QtCore.QMetaObject.invokeMethod(self, "update_vlm_result", QtCore.Qt.QueuedConnection, QtCore.Q_ARG(str, error_msg))

    @QtCore.Slot(str)
    def update_vlm_result(self, result_text):
        self.vlm_result.setPlainText(result_text)
        self.btn_vlm_generate.setEnabled(True)
        self.btn_vlm_generate.setText("🚀 发送至大模型 (Generate)")

    # ==========================================
    # 核心扫描逻辑与图像处理
    # ==========================================
    def add_current_to_bookmarks(self, *args):
        path = self.path_edit.text()
        if path and path not in self.settings["bookmarks"]:
            self.settings["bookmarks"].append(path)
            self.bookmark_list.addItem(path)
            self.save_settings()

    def bookmark_menu(self, pos):
        item = self.bookmark_list.itemAt(pos)
        if not item: return
        menu = QtWidgets.QMenu()
        remove_action = menu.addAction("移除该分类")
        if self._safe_exec(menu, self.bookmark_list.mapToGlobal(pos)) == remove_action:
            path = item.text()
            self.settings["bookmarks"].remove(path)
            self.bookmark_list.takeItem(self.bookmark_list.row(item))
            self.save_settings()

    def start_scan(self, path, force=False):
        path = path.replace("\\", "/")
        is_safe, error_msg = PathValidator.is_path_safe(path)
        if not is_safe: return self.update_status(f"❌ {error_msg}")
        if not os.path.isdir(path): return self.update_status(f"❌ 目录不存在: {path}")
        
        self.path_edit.setText(path)
        self.list_widget.clear()
        self.current_scan_path = path 
        
        if not force and path in self.folder_data_cache:
            for itype, fpath, preview in self.folder_data_cache[path]:
                if itype == "DIR": self.ui_add_folder(fpath)
                else: self.ui_add_file(fpath, preview)
            return
        self.update_status("正在扫描路径...")
        threading.Thread(target=self.scan_logic, args=(path,), daemon=True).start()

    def scan_logic(self, target_dir):
        try: items = os.listdir(target_dir)
        except: return
        temp_cache = []
        for name in items:
            if self.current_scan_path != target_dir: return 
            full_path = os.path.join(target_dir, name).replace("\\", "/")
            if os.path.isfile(full_path) and full_path.lower().endswith(('.txt', '.md')): continue
            
            if os.path.isdir(full_path):
                temp_cache.append(("DIR", full_path, ""))
                QtCore.QMetaObject.invokeMethod(self, "ui_add_folder", QtCore.Qt.QueuedConnection, QtCore.Q_ARG(str, full_path))
            else:
                preview = self.get_preview(full_path)
                temp_cache.append(("FILE", full_path, preview))
                QtCore.QMetaObject.invokeMethod(self, "ui_add_file", QtCore.Qt.QueuedConnection, QtCore.Q_ARG(str, full_path), QtCore.Q_ARG(str, preview))
            time.sleep(0.002)
        if self.current_scan_path == target_dir:
            self.folder_data_cache[target_dir] = temp_cache
            self.update_status(f"扫描完毕。共找到 {len(temp_cache)} 个项目。")

    @QtCore.Slot(str)
    def ui_add_folder(self, path):
        name = os.path.basename(path)
        item = QtWidgets.QListWidgetItem(name)
        item.setData(QtCore.Qt.UserRole, "DIR")
        item.setData(QtCore.Qt.UserRole + 1, path)
        item.setIcon(self.style().standardIcon(QtWidgets.QStyle.SP_DirIcon))
        self.list_widget.addItem(item)

    @QtCore.Slot(str, str)
    def ui_add_file(self, path, preview):
        name = os.path.basename(path)
        item = QtWidgets.QListWidgetItem(name)
        item.setData(QtCore.Qt.UserRole, "FILE")
        item.setData(QtCore.Qt.UserRole + 1, path)
        gif_path = preview.replace(".jpg", ".gif")
        item.setData(QtCore.Qt.UserRole + 2, gif_path) 
        item.setData(QtCore.Qt.UserRole + 3, preview)
        if os.path.exists(preview): item.setIcon(QtGui.QIcon(preview))
        else: item.setIcon(self.style().standardIcon(QtWidgets.QStyle.SP_FileIcon))
        self.list_widget.addItem(item)

    def on_mouse_enter_item(self, item):
        if item is None:
            self.preview_window.stop(); return
        itype = item.data(QtCore.Qt.UserRole)
        if itype == "FILE":
            gif_path = item.data(QtCore.Qt.UserRole + 2)
            jpg_path = item.data(QtCore.Qt.UserRole + 3)
            if os.path.exists(gif_path) or os.path.exists(jpg_path):
                self.preview_window.show_preview(gif_path, jpg_path, QtGui.QCursor.pos())
                return
        self.preview_window.stop()

    def get_preview(self, path):
        phash = hashlib.md5(path.encode('utf-8')).hexdigest()
        jpg_path = os.path.join(self.cache_dir, phash + ".jpg").replace("\\", "/")
        gif_path = os.path.join(self.cache_dir, phash + ".gif").replace("\\", "/")
        if os.path.exists(jpg_path): return jpg_path
        
        ext = path.lower()
        if ext.endswith(('.jpg', '.jpeg', '.png', '.webp', '.bmp', '.tga', '.tif', '.tiff')):
            try:
                img = QtGui.QImage(path)
                if not img.isNull():
                    scaled = img.scaled(1280, 1280, QtCore.Qt.KeepAspectRatio, QtCore.Qt.SmoothTransformation)
                    scaled.save(jpg_path, "JPEG", 85); return jpg_path
            except: pass

        try:
            kwargs = {}
            if sys.platform == "win32":
                si = subprocess.STARTUPINFO()
                si.dwFlags |= subprocess.STARTF_USESHOWWINDOW
                kwargs['startupinfo'] = si
            if ext.endswith(('.mp4', '.mov', '.mxf', '.webm', '.avi', '.mkv', '.flv')):
                subprocess.call([self.ffmpeg_path, '-y', '-ss', '0.1', '-i', path, '-vframes', '1', '-vf', 'scale=1280:-1', '-pix_fmt', 'yuvj420p', jpg_path], **kwargs)
                subprocess.call([self.ffmpeg_path, '-y', '-t', '2', '-i', path, '-vf', 'scale=1280:-1', '-r', '10', gif_path], **kwargs)
            elif ext.endswith(('.exr', '.psd', '.xcf', '.ai')):
                subprocess.call([self.ffmpeg_path, '-y', '-i', path, '-vframes', '1', '-vf', 'scale=1280:-1', '-pix_fmt', 'yuvj420p', jpg_path], **kwargs)
        except: pass
        return jpg_path

    def on_item_double_clicked(self, item):
        self.preview_window.stop()
        itype = item.data(QtCore.Qt.UserRole)
        ipath = item.data(QtCore.Qt.UserRole + 1)
        if itype == "DIR": self.start_scan(ipath)
        elif itype == "FILE":
            base_name = os.path.splitext(ipath)[0]
            txt_path = base_name + ".txt"
            if not os.path.exists(txt_path):
                try:
                    with open(txt_path, "w", encoding="utf-8") as f: f.write("") 
                    self.update_status(f"✨ 已自动创建空白提示词文件: {os.path.basename(txt_path)}")
                except Exception as e:
                    return QtWidgets.QMessageBox.warning(self, "创建失败", f"无法创建TXT文件:\n{e}")
            open_with_default_app(txt_path)

    def go_up(self, *args):
        parent = os.path.dirname(self.path_edit.text().rstrip('/\\'))
        if os.path.isdir(parent): self.start_scan(parent)

    def update_status(self, text):
        QtCore.QMetaObject.invokeMethod(self.status_label, "setText", QtCore.Qt.QueuedConnection, QtCore.Q_ARG(str, text))

if __name__ == "__main__":
    app = QtWidgets.QApplication(sys.argv)
    if sys.platform == "win32":
        import ctypes
        whnd = ctypes.windll.kernel32.GetConsoleWindow()
        if whnd != 0: ctypes.windll.user32.ShowWindow(whnd, 0)
    browser = PromptBrowsertool()
    browser.show()
    sys.exit(app.exec_() if hasattr(app, "exec_") else app.exec())