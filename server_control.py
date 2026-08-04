import os
import signal
import subprocess
import sys
import time
from pathlib import Path
from urllib.error import URLError
from urllib.request import urlopen

ROOT = Path(__file__).resolve().parent
PID_FILE = ROOT / 'server.pid'
HOST = '127.0.0.1'
PORT = 6060
URL = f'http://{HOST}:{PORT}/'


def is_running(pid: int) -> bool:
    if pid <= 0:
        return False
    if os.name == 'nt':
        import ctypes

        PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
        handle = ctypes.windll.kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
        if not handle:
            return False
        ctypes.windll.kernel32.CloseHandle(handle)
        return True

    try:
        os.kill(pid, 0)
    except OSError:
        return False
    return True


def wait_for_server(timeout: float = 8.0) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with urlopen(URL) as response:
                if response.status == 200:
                    return True
        except Exception:
            time.sleep(0.2)
    return False


def start_server() -> int:
    if PID_FILE.exists():
        try:
            pid = int(PID_FILE.read_text(encoding='utf-8').strip())
        except ValueError:
            pid = None
        if pid and is_running(pid):
            print(f'伺服器已在執行中：http://{HOST}:{PORT} (PID {pid})')
            return 0
        PID_FILE.unlink(missing_ok=True)

    creationflags = 0
    popen_kwargs = {
        'cwd': str(ROOT),
        'stdin': subprocess.DEVNULL,
        'stdout': subprocess.DEVNULL,
        'stderr': subprocess.DEVNULL,
        'close_fds': True,
    }

    if os.name == 'nt':
        creationflags = subprocess.CREATE_NEW_PROCESS_GROUP | subprocess.DETACHED_PROCESS
        popen_kwargs['creationflags'] = creationflags
    else:
        popen_kwargs['start_new_session'] = True

    process = subprocess.Popen([sys.executable, 'server.py'], **popen_kwargs)
    PID_FILE.write_text(str(process.pid), encoding='utf-8')

    if wait_for_server():
        print(f'伺服器已啟動：http://{HOST}:{PORT} (PID {process.pid})')
        return 0

    print('伺服器啟動失敗，請檢查 server.py。')
    PID_FILE.unlink(missing_ok=True)
    return 1


def stop_server() -> int:
    if not PID_FILE.exists():
        print('找不到 server.pid，伺服器可能未啟動。')
        return 1

    try:
        pid = int(PID_FILE.read_text(encoding='utf-8').strip())
    except ValueError:
        PID_FILE.unlink(missing_ok=True)
        print('server.pid 格式錯誤，已清除。')
        return 1

    if not is_running(pid):
        PID_FILE.unlink(missing_ok=True)
        print(f'PID {pid} 已不存在，已清除 server.pid。')
        return 0

    sig = signal.SIGTERM if hasattr(signal, 'SIGTERM') else signal.SIGINT
    try:
        os.kill(pid, sig)
    except OSError as exc:
        print(f'停止伺服器失敗：{exc}')
        return 1

    for _ in range(40):
        if not is_running(pid):
            PID_FILE.unlink(missing_ok=True)
            print(f'伺服器已停止 (PID {pid})')
            return 0
        time.sleep(0.1)

    print(f'伺服器可能仍在執行，請手動檢查 PID {pid}。')
    return 1


def status_server() -> int:
    if not PID_FILE.exists():
        print('目前未啟動伺服器。')
        return 0
    try:
        pid = int(PID_FILE.read_text(encoding='utf-8').strip())
    except ValueError:
        print('server.pid 格式錯誤。')
        return 1
    if is_running(pid):
        print(f'伺服器執行中：http://{HOST}:{PORT} (PID {pid})')
        return 0
    print(f'PID {pid} 不存在，建議執行 stop 清理。')
    return 1


def main() -> int:
    action = sys.argv[1].lower() if len(sys.argv) > 1 else 'status'
    if action == 'start':
        return start_server()
    if action == 'stop':
        return stop_server()
    if action == 'status':
        return status_server()
    print('用法：python server_control.py [start|stop|status]')
    return 1


if __name__ == '__main__':
    raise SystemExit(main())
