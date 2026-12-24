import subprocess, json, urllib.request
from pathlib import Path

Path("xenlab").mkdir(exist_ok=True)
Path("xenlab/xenlab.py").write_text(open("x.py").read())
Path("xenlab/README.md").write_text("# XenLab\n\nPure Python port scanner.\n")

user = input("username: ")
token = input("token: ")

subprocess.run(["git", "init"], cwd="xenlab")
subprocess.run(["git", "branch", "-M", "main"], cwd="xenlab")
subprocess.run(["git", "config", "user.name", user], cwd="xenlab")
subprocess.run(["git", "config", "user.email", user + "@users.noreply.github.com"], cwd="xenlab")
subprocess.run(["git", "add", "."], cwd="xenlab")
subprocess.run(["git", "commit", "-m", "v0.1"], cwd="xenlab")

try:
    d = json.dumps({"name": "xenlab"}).encode()
    urllib.request.urlopen(urllib.request.Request(
        "https://api.github.com/user/repos", data=d,
        headers={"Authorization": "token " + token, "Content-Type": "application/json"},
        method="POST"))
except:
    pass

r = subprocess.run(
    ["git", "push", "-u",
     "https://" + user + ":" + token + "@github.com/" + user + "/xenlab.git",
     "main"],
    cwd="xenlab", capture_output=True, text=True)
if r.returncode:
    print(r.stderr.replace(token, "***"))
else:
    print("https://github.com/" + user + "/xenlab")
