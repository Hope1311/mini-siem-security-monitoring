
import socketserver
from datetime import datetime
from pathlib import Path

HOST = "0.0.0.0"
PORT = 5514

PROJECT_DIR = Path(__file__).resolve().parent
DATA_DIR = PROJECT_DIR / "data"
LOG_FILE = DATA_DIR / "live_syslog.log"

DATA_DIR.mkdir(exist_ok=True)


class SyslogHandler(socketserver.StreamRequestHandler):
    def handle(self):
        client_ip = self.client_address[0]
        print(f"[CONNECTED] {client_ip}")

        while True:
            line = self.rfile.readline()
            if not line:
                break

            message = line.decode("utf-8", errors="replace").rstrip()

            if message:
                timestamp = datetime.now().astimezone().isoformat()
                with LOG_FILE.open("a", encoding="utf-8") as file:
                    file.write(f"{timestamp} {message}\n")

                print(f"[RECEIVED] {message}")

        print(f"[DISCONNECTED] {client_ip}")


class SyslogServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


if __name__ == "__main__":
    with SyslogServer((HOST, PORT), SyslogHandler) as server:
        print(f"Mini SIEM receiver listening on {HOST}:{PORT}")
        print(f"Saving logs to: {LOG_FILE}")
        server.serve_forever()
