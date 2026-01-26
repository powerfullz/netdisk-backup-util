import unittest
from encryption import encrypt_name, decrypt_name, encrypt_path, decrypt_path

class TestFilenameEncryption(unittest.TestCase):
    def setUp(self):
        self.password = "test_password_123"

    def test_name_encryption_decryption(self):
        original_name = "hello_world.txt"
        encrypted = encrypt_name(original_name, self.password)
        self.assertTrue(encrypted.startswith("NDB64_"))
        self.assertNotEqual(original_name, encrypted)
        
        decrypted = decrypt_name(encrypted, self.password)
        self.assertEqual(original_name, decrypted)

    def test_name_encryption_with_suffix(self):
        original_name = "hello_world.txt"
        password = self.password
        from encryption import ENCRYPTED_EXT
        
        # 模拟上传逻辑：加密名 + 后缀
        enc_name = encrypt_name(original_name, password)
        remote_name = enc_name + ENCRYPTED_EXT
        
        # 解密应去掉后缀并还原
        decrypted = decrypt_name(remote_name, password)
        self.assertEqual(decrypted, original_name)
        
    def test_deterministic_encryption(self):
        name = "same_name.jpg"
        enc1 = encrypt_name(name, self.password)
        enc2 = encrypt_name(name, self.password)
        self.assertEqual(enc1, enc2)

    def test_path_encryption_decryption(self):
        original_path = "folder1/sub folder/file.name.txt"
        encrypted = encrypt_path(original_path, self.password)
        
        parts = encrypted.split("/")
        self.assertEqual(len(parts), 3)
        for p in parts:
            self.assertTrue(p.startswith("NDB64_"))
            
        decrypted = decrypt_path(encrypted, self.password)
        self.assertEqual(original_path, decrypted)

    def test_empty_and_special(self):
        self.assertEqual(encrypt_name("", self.password), "")
        self.assertEqual(decrypt_name("", self.password), "")
        self.assertEqual(encrypt_path("", self.password), "")
        self.assertEqual(decrypt_path("", self.password), "")
        
        # Non-encrypted string should stay same
        self.assertEqual(decrypt_name("normal_file.txt", self.password), "normal_file.txt")

if __name__ == "__main__":
    unittest.main()
