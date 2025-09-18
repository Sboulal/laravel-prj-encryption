<?php

namespace App\Http\Controllers;

use Illuminate\Http\Request;
use Illuminate\Support\Facades\Storage;
use Aws\Kms\KmsClient;
use Exception;

class FileEncryption extends Controller
{
    private $kms;

    public function __construct()
    {
        $this->kms = new KmsClient([
            'region' => env('AWS_DEFAULT_REGION'),
            'version' => '2014-11-01',
            'credentials' => [
                'key'    => env('AWS_ACCESS_KEY_ID'),
                'secret' => env('AWS_SECRET_ACCESS_KEY'),
            ],
        ]);
    }

    // Encrypt file with authentication
    public function encryptFile(Request $request)
    {
        $file = $request->file('file');

        if (!$file) {
            return response()->json(['message' => 'No file uploaded'], 400);
        }

        try {
            // Step 1: Read file contents
            $fileContent = file_get_contents($file->getRealPath());
            if ($fileContent === false) {
                return response()->json(['message' => 'Failed to read file'], 500);
            }

            // Step 2: Generate random AES key + IV
            $encryptionKey = random_bytes(32); // 256-bit key
            $iv = random_bytes(openssl_cipher_iv_length('AES-256-CBC'));

            // Step 3: Encrypt file content
            $encryptedContent = openssl_encrypt(
                $fileContent,
                'AES-256-CBC',
                $encryptionKey,
                OPENSSL_RAW_DATA,
                $iv
            );

            if ($encryptedContent === false) {
                return response()->json(['message' => 'Encryption failed'], 500);
            }

            // Step 4: Add HMAC for authentication
            $hmacKey = hash('sha256', $encryptionKey . 'hmac', true);
            $hmac = hash_hmac('sha256', $iv . $encryptedContent, $hmacKey, true);

            // Step 5: Encrypt the AES key with AWS KMS
            $result = $this->kms->encrypt([
                'KeyId' => env('AWS_KMS_KEY_ID'),
                'Plaintext' => $encryptionKey,
            ]);

            $encryptedKey = base64_encode($result['CiphertextBlob']);

            // Step 6: Combine IV + HMAC + encrypted content
            $finalContent = base64_encode($iv . $hmac . $encryptedContent);

            // Step 7: Save encrypted file
            $fileName = 'encrypted_' . $file->getClientOriginalName() . '.enc';
            Storage::put('encrypted/' . $fileName, $finalContent);

            // Step 8: Return encrypted key only (IV and HMAC are embedded in file)
            return response()->json([
                'message' => 'File encrypted successfully',
                'encrypted_file' => $fileName,
                'encrypted_key'  => $encryptedKey,
            ]);

        } catch (Exception $e) {
            return response()->json(['message' => 'Encryption error: ' . $e->getMessage()], 500);
        }
    }

    // Decrypt file with authentication verification
    public function decryptFile(Request $request, $fileName)
    {
        $filePath = 'encrypted/' . $fileName;

        if (!Storage::exists($filePath)) {
            return response()->json(['message' => 'File not found'], 404);
        }

        $encryptedKey = $request->input('encrypted_key');

        if (!$encryptedKey) {
            return response()->json(['message' => 'Missing encrypted key'], 400);
        }

        try {
            // Step 1: Get encrypted content and decode
            $encodedContent = Storage::get($filePath);
            $combinedData = base64_decode($encodedContent);
            
            if (strlen($combinedData) < 48) { // 16 (IV) + 32 (HMAC) minimum
                return response()->json(['message' => 'Invalid encrypted file format'], 400);
            }

            // Step 2: Extract IV, HMAC, and encrypted content
            $iv = substr($combinedData, 0, 16);
            $hmac = substr($combinedData, 16, 32);
            $encryptedContent = substr($combinedData, 48);

            // Step 3: Decrypt key with KMS
            $result = $this->kms->decrypt([
                'CiphertextBlob' => base64_decode($encryptedKey),
            ]);

            $decryptionKey = $result['Plaintext'];

            // Step 4: Verify HMAC
            $hmacKey = hash('sha256', $decryptionKey . 'hmac', true);
            $expectedHmac = hash_hmac('sha256', $iv . $encryptedContent, $hmacKey, true);
            
            if (!hash_equals($hmac, $expectedHmac)) {
                return response()->json(['message' => 'Authentication failed - file may be tampered'], 403);
            }

            // Step 5: Decrypt file content
            $decryptedContent = openssl_decrypt(
                $encryptedContent,
                'AES-256-CBC',
                $decryptionKey,
                OPENSSL_RAW_DATA,
                $iv
            );

            if ($decryptedContent === false) {
                return response()->json(['message' => 'Decryption failed'], 500);
            }

            // Step 6: Save decrypted file
            $decryptedFileName = 'decrypted_' . str_replace(['encrypted_', '.enc'], '', $fileName);
            Storage::put('decrypted/' . $decryptedFileName, $decryptedContent);

            return response()->json([
                'message' => 'File decrypted successfully',
                'decrypted_file' => $decryptedFileName,
            ]);

        } catch (Exception $e) {
            return response()->json(['message' => 'Decryption error: ' . $e->getMessage()], 500);
        }
    }
}