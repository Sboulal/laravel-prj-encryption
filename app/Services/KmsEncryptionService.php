<?php

namespace App\Services;

use Aws\Kms\KmsClient;

class KmsEncryptionService
{
    private $kmsClient;
    private $keyId;

    public function __construct()
    {
        $this->kmsClient = new KmsClient([
            'version' => 'latest',
            'region' => env('AWS_DEFAULT_REGION'),
            'credentials' => [
                'key' => env('AWS_ACCESS_KEY_ID'),
                'secret' => env('AWS_SECRET_ACCESS_KEY'),
            ]
        ]);
        
        $this->keyId = env('AWS_KMS_KEY_ID');
    }

    public function encrypt($data)
    {
        $result = $this->kmsClient->encrypt([
            'KeyId' => $this->keyId,
            'Plaintext' => $data,
        ]);

        return base64_encode($result['CiphertextBlob']);
    }

    public function decrypt($encryptedData)
    {
        $result = $this->kmsClient->decrypt([
            'CiphertextBlob' => base64_decode($encryptedData),
        ]);

        return $result['Plaintext'];
    }
}