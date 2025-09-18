
<?php


// tests/Feature/FileEncryptionTest.php
use Tests\Feature;
use Tests\TestCase;
use Illuminate\Http\UploadedFile;
use Illuminate\Support\Facades\Storage;
use App\Http\Controllers\FileEncryption;
use Illuminate\Foundation\Testing\RefreshDatabase;

class FileEncryptionTest extends TestCase
{
    use RefreshDatabase;

    protected function setUp(): void
    {
        parent::setUp();
        
        // Create fake storage disks for testing
        Storage::fake('local');
    }

    /** @test */
    public function it_can_encrypt_a_file_successfully()
    {
        // Create a fake file
        $file = UploadedFile::fake()->create('test_document.txt', 100, 'text/plain');
        
        // Make the request
        $response = $this->post('/api/encrypt', [
            'file' => $file
        ]);

        // Assert the response
        $response->assertStatus(200)
                ->assertJson([
                    'message' => 'File encrypted successfully'
                ])
                ->assertJsonStructure([
                    'message',
                    'encrypted_file'
                ]);

        // Assert the encrypted file exists
        $encryptedFileName = $response->json('encrypted_file');
        Storage::assertExists('encrypted/' . $encryptedFileName);
    }

    /** @test */
    public function it_can_decrypt_an_encrypted_file()
    {
        // First encrypt a file
        $file = UploadedFile::fake()->create('test_document.txt', 100, 'text/plain');
        $encryptResponse = $this->post('/api/encrypt', ['file' => $file]);
        $encryptedFileName = $encryptResponse->json('encrypted_file');

        // Now decrypt it
        $response = $this->get('/api/decrypt/' . $encryptedFileName);

        $response->assertStatus(200)
                ->assertJson([
                    'message' => 'File decrypted successfully'
                ])
                ->assertJsonStructure([
                    'message',
                    'decrypted_file'
                ]);

        // Assert the decrypted file exists
        $decryptedFileName = $response->json('decrypted_file');
        Storage::assertExists('decrypted/' . $decryptedFileName);
    }

    /** @test */
    public function it_returns_404_when_trying_to_decrypt_non_existent_file()
    {
        $response = $this->get('/api/decrypt/non_existent_file.enc');

        $response->assertStatus(404)
                ->assertJson([
                    'message' => 'File not found'
                ]);
    }

    /** @test */
    public function it_handles_file_upload_validation_errors()
    {
        $response = $this->post('/api/encrypt', []);

        $response->assertStatus(422); // Validation error
    }

    /** @test */
    public function encryption_and_decryption_preserves_file_content()
    {
        // Create a file with specific content
        $originalContent = 'This is a test file with specific content for verification.';
        $file = UploadedFile::fake()->createWithContent('test.txt', $originalContent);

        // Encrypt the file
        $encryptResponse = $this->post('/api/encrypt', ['file' => $file]);
        $encryptedFileName = $encryptResponse->json('encrypted_file');

        // Decrypt the file
        $decryptResponse = $this->get('/api/decrypt/' . $encryptedFileName);
        $decryptedFileName = $decryptResponse->json('decrypted_file');

        // Get the decrypted content and verify it matches original
        $decryptedContent = Storage::get('decrypted/' . $decryptedFileName);
        $this->assertEquals($originalContent, $decryptedContent);
    }
}

