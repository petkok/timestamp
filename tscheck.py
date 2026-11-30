import base64
import ctypes
import json
import os
import subprocess
import sys
import tempfile
import threading
import tkinter as tk
from ctypes import wintypes
from tkinter import scrolledtext, ttk
from urllib.parse import urlsplit

import requests


HTTP_TIMEOUT_SECONDS = 20


class DataBlob(ctypes.Structure):
    _fields_ = [
        ("cbData", wintypes.DWORD),
        ("pbData", ctypes.POINTER(ctypes.c_byte)),
    ]


if sys.platform == "win32":
    _crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
    _kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

    _crypt_protect_data = _crypt32.CryptProtectData
    _crypt_protect_data.argtypes = [
        ctypes.POINTER(DataBlob),
        wintypes.LPCWSTR,
        ctypes.POINTER(DataBlob),
        ctypes.c_void_p,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(DataBlob),
    ]
    _crypt_protect_data.restype = wintypes.BOOL

    _crypt_unprotect_data = _crypt32.CryptUnprotectData
    _crypt_unprotect_data.argtypes = [
        ctypes.POINTER(DataBlob),
        ctypes.POINTER(wintypes.LPWSTR),
        ctypes.POINTER(DataBlob),
        ctypes.c_void_p,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(DataBlob),
    ]
    _crypt_unprotect_data.restype = wintypes.BOOL

    _local_free = _kernel32.LocalFree
    _local_free.argtypes = [wintypes.HLOCAL]
    _local_free.restype = wintypes.HLOCAL


def protect_password(password):
    if sys.platform != "win32":
        return password.encode("utf-8")

    password_bytes = password.encode("utf-8")
    input_buffer = ctypes.create_string_buffer(password_bytes)
    input_blob = DataBlob(
        len(password_bytes),
        ctypes.cast(input_buffer, ctypes.POINTER(ctypes.c_byte)),
    )
    output_blob = DataBlob()
    if not _crypt_protect_data(
        ctypes.byref(input_blob), None, None, None, None, 0, ctypes.byref(output_blob)
    ):
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        return ctypes.string_at(output_blob.pbData, output_blob.cbData)
    finally:
        _local_free(ctypes.cast(output_blob.pbData, wintypes.HLOCAL))


def unprotect_password(encrypted_password):
    if sys.platform != "win32":
        return encrypted_password.decode("utf-8")

    input_buffer = ctypes.create_string_buffer(encrypted_password)
    input_blob = DataBlob(
        len(encrypted_password),
        ctypes.cast(input_buffer, ctypes.POINTER(ctypes.c_byte)),
    )
    output_blob = DataBlob()
    if not _crypt_unprotect_data(
        ctypes.byref(input_blob), None, None, None, None, 0, ctypes.byref(output_blob)
    ):
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        return ctypes.string_at(output_blob.pbData, output_blob.cbData).decode("utf-8")
    finally:
        _local_free(ctypes.cast(output_blob.pbData, wintypes.HLOCAL))


def get_settings_path():
    if sys.platform == "win32":
        app_data = os.environ.get("APPDATA")
        if not app_data:
            raise OSError("Не е намерена папката AppData за запазване на настройките.")
        return os.path.join(app_data, "ACSTRE", "TimestampCheck", "settings.json")

    config_home = os.environ.get("XDG_CONFIG_HOME")
    if not config_home:
        config_home = os.path.join(os.path.expanduser("~"), ".config")
    return os.path.join(config_home, "ACSTRE", "TimestampCheck", "settings.json")


def load_settings():
    settings_path = get_settings_path()
    try:
        with open(settings_path, encoding="utf-8") as settings_file:
            settings = json.load(settings_file)
    except FileNotFoundError:
        return None

    if not isinstance(settings, dict):
        raise ValueError("Файлът със запазените настройки е невалиден.")

    address = settings.get("address")
    username = settings.get("username")
    encrypted_password = settings.get("password")
    if not all(isinstance(value, str) for value in (address, username, encrypted_password)):
        raise ValueError("Файлът със запазените настройки съдържа невалидни данни.")

    password = (
        unprotect_password(base64.b64decode(encrypted_password, validate=True))
        if encrypted_password
        else ""
    )
    return address, username, password


def save_settings(address, username, password):
    encrypted_password = (
        base64.b64encode(protect_password(password)).decode("ascii") if password else ""
    )
    settings_path = get_settings_path()
    settings_directory = os.path.dirname(settings_path)
    os.makedirs(settings_directory, exist_ok=True)

    temporary_path = None
    try:
        with tempfile.NamedTemporaryFile(
            "w", encoding="utf-8", dir=settings_directory, delete=False
        ) as settings_file:
            temporary_path = settings_file.name
            json.dump(
                {
                    "address": address,
                    "username": username,
                    "password": encrypted_password,
                },
                settings_file,
            )
        os.replace(temporary_path, settings_path)
        temporary_path = None
    finally:
        if temporary_path and os.path.exists(temporary_path):
            os.remove(temporary_path)


def get_openssl_paths():
    if getattr(sys, "frozen", False):
        openssl_directory = os.path.join(sys._MEIPASS, "openssl")
        openssl_executable = os.path.join(
            openssl_directory,
            "openssl.exe" if sys.platform == "win32" else "openssl",
        )
        openssl_config = os.path.join(openssl_directory, "openssl.cnf")
        if not os.path.isfile(openssl_executable):
            raise RuntimeError("Включената OpenSSL програма липсва от разпространението.")
    else:
        openssl_executable = "openssl"
        openssl_config = os.environ.get("OPENSSL_CONF")

    environment = os.environ.copy()
    if openssl_config and os.path.isfile(openssl_config):
        environment["OPENSSL_CONF"] = openssl_config
    if getattr(sys, "frozen", False):
        environment["PATH"] = openssl_directory + os.pathsep + environment.get("PATH", "")
    return openssl_executable, environment


def validate_address(address):
    address = address.strip()
    if not address:
        raise ValueError("Адресът на timestamp сървъра е задължителен.")

    parsed = urlsplit(address)
    if parsed.scheme not in ("http", "https"):
        raise ValueError("Адресът трябва да започва с http:// или https://.")
    if not parsed.netloc:
        raise ValueError("Адресът не съдържа валиден хост.")
    return address


def run_openssl(arguments):
    try:
        openssl_executable, environment = get_openssl_paths()
        completed = subprocess.run(
            [openssl_executable, "ts", *arguments],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=10,
            check=False,
            env=environment,
        )
    except FileNotFoundError as exc:
        raise RuntimeError("OpenSSL не е намерен. Той е необходим за RFC 3161 заявка.") from exc
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError("OpenSSL заявката отне твърде много време.") from exc

    if completed.returncode != 0:
        detail = (completed.stderr or completed.stdout).strip()
        raise RuntimeError(detail or "OpenSSL не успя да обработи RFC 3161 заявката.")
    return completed.stdout


def create_timestamp_request():
    temp_directory = tempfile.TemporaryDirectory(prefix="tscheck_")
    data_path = os.path.join(temp_directory.name, "healthcheck.bin")
    request_path = os.path.join(temp_directory.name, "request.tsq")

    with open(data_path, "wb") as data_file:
        data_file.write(os.urandom(32))

    run_openssl(
        [
            "-query",
            "-data",
            data_path,
            "-sha256",
            "-cert",
            "-out",
            request_path,
        ]
    )
    with open(request_path, "rb") as request_file:
        request_der = request_file.read()
    temp_directory.cleanup()
    return request_der


def describe_http_error(status_code, response_text):
    names = {
        400: "Невалидна RFC 3161 заявка.",
        401: "Неуспешна HTTP автентикация.",
        403: "Достъпът е забранен.",
        404: "Timestamp endpoint-ът не е намерен.",
        408: "Сървърът изтече преди да обработи заявката.",
        413: "Заявката е твърде голяма.",
        429: "Сървърът ограничава заявките.",
        500: "Вътрешна грешка на timestamp сървъра.",
        502: "Сървърът-посредник не можа да достигне timestamp сървъра.",
        503: "Timestamp услугата е временно недостъпна.",
        504: "Времето за отговор на timestamp сървъра изтече.",
    }
    detail = names.get(status_code, "Сървърът върна неочакван HTTP статус.")
    text = response_text.strip()
    if text:
        detail += "\nТекст на отговора: " + text[:1000]
    return f"HTTP {status_code}: {detail}"


def parse_timestamp_reply(reply_der):
    with tempfile.TemporaryDirectory(prefix="tscheck_reply_") as temp_directory:
        reply_path = os.path.join(temp_directory, "response.tsr")
        with open(reply_path, "wb") as reply_file:
            reply_file.write(reply_der)

        text = run_openssl(["-reply", "-in", reply_path, "-text"])

    status = None
    failure_info = []
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("Status:"):
            status = stripped.split(":", 1)[1].strip()
        if stripped.startswith("Failure info:"):
            failure_info.append(stripped.split(":", 1)[1].strip())

    if status in ("Granted", "Granted."):
        return "Успешно получаване на времеви печат", text

    if status:
        detail = f"RFC 3161 статус: отказ ({status})."
    else:
        detail = "RFC 3161 отговорът не съдържа валиден статус."
    if failure_info:
        detail += "\nИнформация за отказ: " + "; ".join(failure_info)
    if text.strip():
        detail += "\nПодробен отговор:\n" + text[:4000]
    return detail, text


def check_timestamp_server(address, username, password):
    address = validate_address(address)

    try:
        request_der = create_timestamp_request()
    except RuntimeError as exc:
        raise RuntimeError(f"Грешка при създаване на RFC 3161 заявка:\n{exc}") from exc

    try:
        response = requests.post(
            address,
            data=request_der,
            headers={
                "Content-Type": "application/timestamp-query",
                "Accept": "application/timestamp-reply",
            },
            auth=(username, password) if username or password else None,
            timeout=HTTP_TIMEOUT_SECONDS,
        )
    except requests.exceptions.SSLError as exc:
        raise RuntimeError(f"Грешка при HTTPS/TLS валидиране:\n{exc}") from exc
    except requests.exceptions.Timeout as exc:
        raise RuntimeError(
            f"Сървърът не отговори в рамките на {HTTP_TIMEOUT_SECONDS} секунди:\n{exc}"
        ) from exc
    except requests.exceptions.ConnectionError as exc:
        raise RuntimeError(f"Неуспешно свързване със timestamp сървъра:\n{exc}") from exc
    except requests.exceptions.RequestException as exc:
        raise RuntimeError(f"Грешка при HTTP заявката:\n{exc}") from exc

    if response.status_code != 200:
        raise RuntimeError(describe_http_error(response.status_code, response.text))

    content_type = response.headers.get("Content-Type", "").split(";", 1)[0].strip().lower()
    if content_type not in ("", "application/timestamp-reply", "application/pkcs7-mime"):
        raise RuntimeError(
            f"Неочакван тип съдържание на отговора: {content_type or 'липсващ'}.\n"
            "Очаква се application/timestamp-reply."
        )

    if not response.content:
        raise RuntimeError("Сървърът върна празен RFC 3161 отговор.")

    try:
        result, details = parse_timestamp_reply(response.content)
    except RuntimeError as exc:
        raise RuntimeError(f"Отговорът не е валиден RFC 3161 TimestampResp:\n{exc}") from exc

    if result == "Успешно получаване на времеви печат":
        return result, details
    raise RuntimeError(result)


class TimestampCheckApp(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("ACSTRE Timestamp Server Check")
        self.geometry("720x520")
        self.minsize(620, 420)

        main = ttk.Frame(self, padding=16)
        main.pack(fill=tk.BOTH, expand=True)

        ttk.Label(main, text="Адрес на timestamp сървър:").grid(
            row=0, column=0, sticky="w"
        )
        self.address_entry = ttk.Entry(main)
        self.address_entry.grid(row=1, column=0, columnspan=2, sticky="ew", pady=(4, 12))
        self.address_entry.insert(0, "https://")

        ttk.Label(main, text="Потребителско име:").grid(row=2, column=0, sticky="w")
        ttk.Label(main, text="Парола:").grid(row=2, column=1, sticky="w")

        self.username_entry = ttk.Entry(main)
        self.username_entry.grid(row=3, column=0, sticky="ew", padx=(0, 8), pady=(4, 12))
        self.password_entry = ttk.Entry(main, show="*")
        self.password_entry.grid(row=3, column=1, sticky="ew", pady=(4, 12))

        main.columnconfigure(0, weight=1)
        main.columnconfigure(1, weight=1)

        self.check_button = ttk.Button(
            main, text="Проверка", command=self.start_check
        )
        self.check_button.grid(row=4, column=0, columnspan=2, pady=(2, 12), ipadx=12)

        ttk.Label(main, text="Резултат:").grid(row=5, column=0, sticky="w")
        self.result_text = scrolledtext.ScrolledText(
            main, wrap=tk.WORD, height=16, font=("TkFixedFont", 10)
        )
        self.result_text.grid(row=6, column=0, columnspan=2, sticky="nsew", pady=(4, 0))
        main.rowconfigure(6, weight=1)

        self.address_entry.bind("<Return>", lambda _event: self.start_check())
        self.password_entry.bind("<Return>", lambda _event: self.start_check())
        self.protocol("WM_DELETE_WINDOW", self.close_app)
        self.load_saved_settings()

    def set_result_text(self, message):
        self.result_text.configure(state=tk.NORMAL)
        self.result_text.delete("1.0", tk.END)
        self.result_text.insert(tk.END, message)
        self.result_text.configure(state=tk.DISABLED)

    def load_saved_settings(self):
        try:
            settings = load_settings()
        except (OSError, ValueError, TypeError) as exc:
            self.set_result_text(f"Грешка при зареждане на запазените данни:\n{exc}")
            return

        if settings is not None:
            address, username, password = settings
            self.address_entry.delete(0, tk.END)
            self.address_entry.insert(0, address)
            self.username_entry.insert(0, username)
            self.password_entry.insert(0, password)

    def close_app(self):
        try:
            save_settings(
                self.address_entry.get(),
                self.username_entry.get(),
                self.password_entry.get(),
            )
        except (OSError, ValueError, TypeError) as exc:
            self.set_result_text(f"Грешка при запазване на въведените данни:\n{exc}")
            return
        self.destroy()

    def set_busy(self, busy):
        self.check_button.configure(
            state=tk.DISABLED if busy else tk.NORMAL,
            text="Проверява се..." if busy else "Проверка",
        )

    def start_check(self):
        address = self.address_entry.get()
        username = self.username_entry.get()
        password = self.password_entry.get()

        self.set_busy(True)
        self.result_text.configure(state=tk.NORMAL)
        self.result_text.delete("1.0", tk.END)
        self.result_text.insert(tk.END, "Извършва се проверка на timestamp сървъра...\n")
        self.result_text.configure(state=tk.DISABLED)

        thread = threading.Thread(
            target=self.run_check,
            args=(address, username, password),
            daemon=True,
        )
        thread.start()

    def run_check(self, address, username, password):
        try:
            result, details = check_timestamp_server(address, username, password)
            message = f"{result}\n\nПодробности от RFC 3161 отговора:\n{details}"
        except Exception as exc:
            message = f"Грешка при проверката:\n{exc}"

        self.after(0, lambda: self.show_result(message))

    def show_result(self, message):
        self.set_result_text(message)
        self.set_busy(False)


def main():
    app = TimestampCheckApp()
    app.mainloop()


if __name__ == "__main__":
    main()