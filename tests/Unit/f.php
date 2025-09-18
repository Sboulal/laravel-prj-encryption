<?php
namespace Tests\Unit;

use App\Services\KmsEncryptionService;
use Aws\Kms\KmsClient;
use Mockery;
use PHPUnit\Framework\TestCase;

class KmsEncryptionServiceTest extends TestCase
{
    protected $mockKmsClient;
    protected $kmsService;

    protected function setUp(): void
    {
        parent::setUp();
        
        $this->mockKmsClient = Mockery::mock(KmsClient::class);
        
        // Create service instance and inject mock
        $this->kmsService = new KmsEncryptionService();
        
        // Use reflection to inject the mock client
        $reflection = new \ReflectionClass($this->kmsService);
        $property = $reflection->getProperty('kmsClient');
        $property->setAccessible(true);
        $property->setValue($this->kmsService, $this->mockKmsClient);
    }

    /** @test */
    public function it_can_encrypt_data()
    {
        $plaintext = 'Hello, World!';
        $mockCiphertext = 'encrypted_data_blob';
        
        $this->mockKmsClient
            ->shouldReceive('encrypt')
            ->once()
            ->with([
                'KeyId' => env('AWS_KMS_KEY_ID'),
                'Plaintext' => $plaintext,
            ])
            ->andReturn([
                'CiphertextBlob' => $mockCiphertext
            ]);

        $result = $this->kmsService->encrypt($plaintext);

        $this->assertEquals(base64_encode($mockCiphertext), $result);
    }

    /** @test */
    public function it_can_decrypt_data()
    {
        $encryptedData = base64_encode('encrypted_data_blob');
        $expectedPlaintext = 'Hello, World!';
        
        $this->mockKmsClient
            ->shouldReceive('decrypt')
            ->once()
            ->with([
                'CiphertextBlob' => base64_decode($encryptedData)
            ])
            ->andReturn([
                'Plaintext' => $expectedPlaintext
            ]);

        $result = $this->kmsService->decrypt($encryptedData);

        $this->assertEquals($expectedPlaintext, $result);
    }

    protected function tearDown(): void
    {
        Mockery::close();
        parent::tearDown();
    }
}