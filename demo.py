"""Generate the original synthetic scan logs, preserving existing files."""

ssh = [
    f"Dec 24 10:00:{i:02d} srv sshd[100]: Failed password for root from 203.0.113.7 port 5000 ssh2"
    for i in range(6)
]
ssh.append(
    "Dec 24 10:00:30 srv sshd[100]: Accepted password for root from 203.0.113.7 port 5001 ssh2"
)
web = ['198.51.100.9 - - [24/Dec/2026:10:02:00 +0000] "GET /.env HTTP/1.1" 404 10']

if __name__ == "__main__":
    for name, lines in (("auth.log", ssh), ("access.log", web)):
        with open(name, "x", encoding="utf-8") as file:
            file.write("\n".join(lines) + "\n")
