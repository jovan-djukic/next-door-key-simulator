import base64
import os
import uuid

class KeyGenerator:
    @staticmethod
    def generate_key(size: int) -> dict:
        bits_bytes = int(size / 8)
        random_bytes = os.urandom(bits_bytes)
        generated_key = base64.b64encode(random_bytes).decode('ascii')
        key_id = str(uuid.uuid4())
        # Key IDs only: key material is never logged.
        print(f"Generated a {size}-bit key, key_ID={key_id}")
        return {
            'key_ID': key_id,
            'key': generated_key
        }