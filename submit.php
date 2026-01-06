<?php
/**
 * Form Submission Handler with PHPMailer
 * Handles POST requests from the quote request form.
 * 
 * Features:
 * - Input sanitization and validation
 * - Honeypot spam protection
 * - Email notification via SMTP (PHPMailer)
 * - Environment variables from .env file
 * - File logging as backup
 * - Secure error handling
 */

// Start output buffering to prevent "headers already sent" errors
ob_start();

// Include PHPMailer
require_once __DIR__ . '/phpmailer/PHPMailer.php';
require_once __DIR__ . '/phpmailer/SMTP.php';
require_once __DIR__ . '/phpmailer/Exception.php';

use PHPMailer\PHPMailer\PHPMailer;
use PHPMailer\PHPMailer\SMTP;
use PHPMailer\PHPMailer\Exception;

// ============================================================================
// LOAD ENVIRONMENT VARIABLES FROM .env FILE
// ============================================================================

/**
 * Simple .env file parser
 * Loads environment variables from a .env file
 */
function load_env(string $path): void {
    if (!file_exists($path)) {
        return;
    }
    
    $lines = file($path, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
    
    foreach ($lines as $line) {
        // Skip comments
        if (strpos(trim($line), '#') === 0) {
            continue;
        }
        
        // Parse KEY=VALUE
        if (strpos($line, '=') !== false) {
            list($key, $value) = explode('=', $line, 2);
            $key = trim($key);
            $value = trim($value);
            
            // Remove quotes if present
            if (preg_match('/^["\'](.*)["\']\s*$/', $value, $matches)) {
                $value = $matches[1];
            }
            
            // Set as environment variable
            putenv("$key=$value");
            $_ENV[$key] = $value;
        }
    }
}

// Load .env file
load_env(__DIR__ . '/.env');

/**
 * Get environment variable with fallback
 */
function env(string $key, $default = null) {
    $value = getenv($key);
    return $value !== false ? $value : $default;
}

// ============================================================================
// CONFIGURATION (loaded from .env file)
// ============================================================================

// Set to true to enable email sending, false for file logging only
define('SEND_EMAIL', true);

// Recipient email address (where you want to receive form submissions)
define('RECIPIENT_EMAIL', env('RECIPIENT_EMAIL', 'your-email@example.com'));

// Email subject prefix
define('EMAIL_SUBJECT', 'New Quote Request');

// Log file path (used when SEND_EMAIL is false or as a backup)
define('LOG_FILE', __DIR__ . '/submissions.log');

// Redirect URL (back to the form)
define('REDIRECT_URL', 'index.html');

// ============================================================================
// SMTP CONFIGURATION (loaded from .env file)
// ============================================================================

// SMTP Provider: 'gmail' or 'custom'
define('SMTP_PROVIDER', env('SMTP_PROVIDER', 'gmail'));

// Gmail SMTP Settings
define('GMAIL_HOST', env('GMAIL_HOST', 'smtp.gmail.com'));
define('GMAIL_PORT', (int) env('GMAIL_PORT', 587));
define('GMAIL_USERNAME', env('GMAIL_USERNAME', ''));
define('GMAIL_PASSWORD', env('GMAIL_PASSWORD', ''));

// Custom SMTP Settings (Hostinger, cPanel, etc.)
define('CUSTOM_HOST', env('CUSTOM_HOST', 'smtp.hostinger.com'));
define('CUSTOM_PORT', (int) env('CUSTOM_PORT', 587));
define('CUSTOM_USERNAME', env('CUSTOM_USERNAME', ''));
define('CUSTOM_PASSWORD', env('CUSTOM_PASSWORD', ''));

// From Name
define('FROM_NAME', env('FROM_NAME', 'Quote Request Form'));

// ============================================================================
// SECURITY HEADERS
// ============================================================================

header('X-Content-Type-Options: nosniff');
header('X-Frame-Options: DENY');
header('X-XSS-Protection: 1; mode=block');

// ============================================================================
// HELPER FUNCTIONS
// ============================================================================

/**
 * Sanitize input string
 */
function sanitize_input(string $input): string {
    $input = trim($input);
    $input = stripslashes($input);
    $input = htmlspecialchars($input, ENT_QUOTES, 'UTF-8');
    return $input;
}

/**
 * Validate email format
 */
function validate_email(string $email): bool {
    return filter_var($email, FILTER_VALIDATE_EMAIL) !== false;
}

/**
 * Validate phone number (allows digits, spaces, +, -, parentheses)
 */
function validate_phone(string $phone): bool {
    return preg_match('/^[\d\s\+\-\(\)]{7,20}$/', $phone) === 1;
}

/**
 * Validate name (letters, spaces, hyphens, apostrophes)
 */
function validate_name(string $name): bool {
    return preg_match('/^[A-Za-z\s\-\']{2,100}$/', $name) === 1;
}

/**
 * Get list of valid services
 */
function get_valid_services(): array {
    return [
        'Health & Social Care Cleaning',
        'Residential Cleaning',
        'Commercial Office Cleaning',
        'Janitorial Services',
        'Light Maintenance',
        'Minor Repairs',
        'Waste Management',
        'Multiple Services',
        'Other'
    ];
}

/**
 * Validate service selection
 */
function validate_service(string $service): bool {
    return in_array($service, get_valid_services(), true);
}

/**
 * Log submission to file
 */
function log_submission(array $data): bool {
    $timestamp = date('Y-m-d H:i:s');
    $log_entry = sprintf(
        "[%s] Name: %s | Email: %s | Phone: %s | Service: %s | Message: %s\n%s\n",
        $timestamp,
        $data['name'],
        $data['email'],
        $data['phone'],
        $data['service'],
        $data['message'],
        str_repeat('-', 80)
    );
    
    return file_put_contents(LOG_FILE, $log_entry, FILE_APPEND | LOCK_EX) !== false;
}

/**
 * Send email notification using PHPMailer
 */
function send_email_notification(array $data): bool {
    $mail = new PHPMailer(true);
    
    try {
        // Server settings based on provider
        $mail->isSMTP();
        $mail->SMTPAuth = true;
        $mail->SMTPSecure = PHPMailer::ENCRYPTION_STARTTLS;
        
        if (SMTP_PROVIDER === 'gmail') {
            $mail->Host = GMAIL_HOST;
            $mail->Port = GMAIL_PORT;
            $mail->Username = GMAIL_USERNAME;
            $mail->Password = GMAIL_PASSWORD;
            $mail->setFrom(GMAIL_USERNAME, FROM_NAME);
        } else {
            // Custom SMTP (Hostinger, cPanel, etc.)
            $mail->Host = CUSTOM_HOST;
            $mail->Port = CUSTOM_PORT;
            $mail->Username = CUSTOM_USERNAME;
            $mail->Password = CUSTOM_PASSWORD;
            $mail->setFrom(CUSTOM_USERNAME, FROM_NAME);
        }
        
        // Recipients
        $mail->addAddress(RECIPIENT_EMAIL);
        $mail->addReplyTo($data['email'], $data['name']);
        
        // Content
        $mail->isHTML(false);
        $mail->Subject = EMAIL_SUBJECT . ' from ' . $data['name'];
        
        $body = "New Quote Request Received\n";
        $body .= "==========================\n\n";
        $body .= "Name: " . $data['name'] . "\n";
        $body .= "Email: " . $data['email'] . "\n";
        $body .= "Phone: " . $data['phone'] . "\n";
        $body .= "Service: " . $data['service'] . "\n\n";
        $body .= "Message:\n" . $data['message'] . "\n\n";
        $body .= "Submitted: " . date('Y-m-d H:i:s') . "\n";
        
        $mail->Body = $body;
        
        $mail->send();
        return true;
        
    } catch (Exception $e) {
        // Log the error for debugging (optional)
        error_log("PHPMailer Error: " . $mail->ErrorInfo);
        return false;
    }
}

/**
 * Redirect with status message
 */
function redirect(string $status, string $message = ''): void {
    $url = REDIRECT_URL . '?status=' . urlencode($status);
    if ($message) {
        $url .= '&message=' . urlencode($message);
    }
    header('Location: ' . $url);
    exit;
}

// ============================================================================
// MAIN PROCESSING
// ============================================================================

// Only accept POST requests
if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    redirect('error', 'Invalid request method.');
}

// Honeypot check - if this field is filled, it's likely a bot
if (!empty($_POST['website'])) {
    // Silently redirect to success to fool bots
    redirect('success');
}

// Collect and sanitize inputs
$name = isset($_POST['name']) ? sanitize_input($_POST['name']) : '';
$email = isset($_POST['email']) ? sanitize_input($_POST['email']) : '';
$phone = isset($_POST['phone']) ? sanitize_input($_POST['phone']) : '';
$service = isset($_POST['service']) ? sanitize_input($_POST['service']) : '';
$message = isset($_POST['message']) ? sanitize_input($_POST['message']) : '';

// Validation
$errors = [];

if (empty($name)) {
    $errors[] = 'Name is required.';
} elseif (!validate_name($name)) {
    $errors[] = 'Please enter a valid name (letters, spaces, hyphens only).';
}

if (empty($email)) {
    $errors[] = 'Email is required.';
} elseif (!validate_email($email)) {
    $errors[] = 'Please enter a valid email address.';
}

if (empty($phone)) {
    $errors[] = 'Phone number is required.';
} elseif (!validate_phone($phone)) {
    $errors[] = 'Please enter a valid phone number.';
}

if (empty($service)) {
    $errors[] = 'Please select a service.';
} elseif (!validate_service($service)) {
    $errors[] = 'Please select a valid service option.';
}

if (empty($message)) {
    $errors[] = 'Message is required.';
} elseif (strlen($message) < 10) {
    $errors[] = 'Please provide more details in your message (at least 10 characters).';
} elseif (strlen($message) > 5000) {
    $errors[] = 'Message is too long (maximum 5000 characters).';
}

// If there are validation errors, redirect with the first error
if (!empty($errors)) {
    redirect('error', $errors[0]);
}

// Prepare data array
$submission_data = [
    'name' => $name,
    'email' => $email,
    'phone' => $phone,
    'service' => $service,
    'message' => $message
];

// Process submission
$log_success = log_submission($submission_data);

if (SEND_EMAIL) {
    $email_success = send_email_notification($submission_data);
    
    if (!$email_success && !$log_success) {
        redirect('error', 'Unable to process your request. Please try again later.');
    }
} else {
    if (!$log_success) {
        redirect('error', 'Unable to process your request. Please try again later.');
    }
}

// Success!
redirect('success');
