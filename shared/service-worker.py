import base64, json, os, re, subprocess, sys
from pathlib import Path

def require(condition):
    if not condition:
        raise ValueError()

def fields(data, keys):
    require(set(data) == set(keys.split()) | {"mode"})

def flag(value):
    require(type(value) is bool)
    return str(int(value))

def port(value, minimum=1):
    require(type(value) is int and minimum <= value <= 65535)
    return str(value)

def deploy(script="DEPLOY_SCRIPT", **options):
    env = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "HOME": "/root", "LANG": "C.UTF-8"}
    # Avoid exposing ACLs and API bodies through process arguments or inherited environments.
    body = SCRIPTS[script]
    if PLUGIN == "adguard-home":
        inputs = [options.pop("ADGUARD_ACCESS_JSON_B64", ""), options.pop("ADGUARD_API_BODY_B64", "")]
        body = "IFS= read -r ADGUARD_ACCESS_JSON_B64 || exit 1\nIFS= read -r ADGUARD_API_BODY_B64 || exit 1\n" + body
        result = subprocess.run(["/bin/bash", "-c", body, PLUGIN], env={**env, **options},
                                input=("\n".join(inputs) + "\n").encode())
        sys.exit(result.returncode)
    os.execve("/bin/bash", ["bash", "-c", body, PLUGIN], {**env, **options})
