import sqlite3, time
from argon2 import PasswordHasher, exceptions

ph = PasswordHasher()
weak = ["123456", "password", "admin", "letmein", "qwerty"]
conn = sqlite3.connect("users.db")
for username, hash_ in conn.execute("SELECT username,password_hash FROM users"):
    print(f"\nTesting {username} ...")
    for pwd in weak:
        start = time.time()
        try:
            ph.verify(hash_, pwd)
            print(f"  -> Weak password matched: {pwd}")
        except exceptions.VerifyMismatchError:
            pass
        end = time.time()
        print(f"    Tried '{pwd}' in {end-start:.4f}s")
conn.close()
