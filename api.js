const express = require('express');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const pool = require('./db');
require('dotenv').config();

// Initialize Twilio client
const twilio = require('twilio');
const twilioAccountSid = process.env.TWILIO_ACCOUNT_SID;
const twilioAuthToken = process.env.TWILIO_AUTH_TOKEN;
const twilioPhoneNumber = process.env.TWILIO_PHONE_NUMBER;
const twilioClient = twilio(twilioAccountSid, twilioAuthToken);


const app = express();
const PORT = process.env.PORT || 3000;

app.use(express.json());

// --- Utility function to generate a random 6-digit code ---
function generateVerificationCode() {
    return Math.floor(100000 + Math.random() * 900000).toString(); // Generates a 6-digit number
}

// --- NEW API ENDPOINT: Send Verification Code ---
app.post('/send-verification-code', async (req, res) => {
    console.log('--- Entering /send-verification-code route ---');
    const { phone_number, context } = req.body; // context could be 'signin' or 'forgot_password'

    if (!phone_number) {
        return res.status(400).json({ status: 'error', message: 'Phone number is required.' });
    }

    // Optional: Basic phone number format validation (can be more robust)
    if (!phone_number.match(/^\+\d{1,3}\d{9,10}$/)) { // Simple regex for +<country_code><local_number>
         return res.status(400).json({ status: 'error', message: 'Invalid phone number format. Please include country code, e.g., +2557XXXXXXXX.' });
    }

    try {
        // Check if the phone number is registered if the context is sign-in/forgot-password
        if (context === 'forgot_password') {
            const [users] = await pool.execute('SELECT id FROM users WHERE phone_number = ?', [phone_number]);
            if (users.length === 0) {
                return res.status(404).json({ status: 'error', message: 'Phone number not found in our records.' });
            }
        }

        const verificationCode = generateVerificationCode();
        // Set expiry time (e.g., 10 minutes from now)
        const expiresAt = new Date(Date.now() + 10 * 60 * 1000); // 10 minutes in milliseconds

        // Store or update the verification code in your database
        await pool.execute(
            'INSERT INTO verification_codes (phone_number, code, expires_at) VALUES (?, ?, ?) ON DUPLICATE KEY UPDATE code = VALUES(code), expires_at = VALUES(expires_at)',
            [phone_number, verificationCode, expiresAt]
        );

        // --- Start of new message customization ---
        let messageBody = '';
        switch (context) {
            case 'signin':
                messageBody = `Your sign-in verification code for Kijumbe is: ${verificationCode}. It expires in 10 minutes.`;
                break;
            case 'forgot_password':
                messageBody = `Your password reset code for Kijumbe is: ${verificationCode}. It expires in 10 minutes.`;
                break;
            case 'registration': // Added for clarity if you use it for new registrations
                messageBody = `Welcome to Kijumbe! Your registration verification code is: ${verificationCode}. It expires in 10 minutes.`;
                break;
            default:
                messageBody = `Your verification code is: ${verificationCode}. It expires in 10 minutes.`;
        }
        // --- End of new message customization ---

        // Send the verification code via SMS using Twilio
        await twilioClient.messages.create({
            body: messageBody, // Use the dynamically created messageBody
            to: phone_number,
            from: twilioPhoneNumber // Your Twilio phone number
        });

        console.log(`Verification code ${verificationCode} sent to ${phone_number} for context: ${context}`);
        res.status(200).json({ status: 'success', message: 'Verification code sent successfully!' });

    } catch (error) {
        console.error('Error sending verification code:', error);
        res.status(500).json({ status: 'error', message: 'Failed to send verification code. Please try again.' });
    }
});

// --- NEW API ENDPOINT: Verify Code ---
app.post('/verify-code', async (req, res) => {
    console.log('--- Entering /verify-code route ---');
    const { phone_number, code } = req.body;

    if (!phone_number || !code) {
        return res.status(400).json({ status: 'error', message: 'Phone number and code are required.' });
    }

    try {
        const [results] = await pool.execute(
            'SELECT code, expires_at FROM verification_codes WHERE phone_number = ?',
            [phone_number]
        );

        if (results.length === 0) {
            return res.status(404).json({ status: 'error', message: 'No verification code found for this number.' });
        }

        const storedCode = results[0].code;
        const expiresAt = new Date(results[0].expires_at);

        if (code !== storedCode) {
            return res.status(401).json({ status: 'error', message: 'Invalid verification code.' });
        }

        if (new Date() > expiresAt) {
            // Optionally delete expired code
            await pool.execute('DELETE FROM verification_codes WHERE phone_number = ?', [phone_number]);
            return res.status(400).json({ status: 'error', message: 'Verification code has expired. Please request a new one.' });
        }

        // Code is valid and not expired
        // You might want to delete the code from the database after successful verification
        await pool.execute('DELETE FROM verification_codes WHERE phone_number = ?', [phone_number]);

        res.status(200).json({ status: 'success', message: 'Phone number verified successfully!' });

    } catch (error) {
        console.error('Error verifying code:', error);
        res.status(500).json({ status: 'error', message: 'Internal server error during code verification.' });
    }
});

// --- Existing Routes (No changes needed unless specified) ---
app.get('/', (req, res) => {
    console.log('Received GET request for /');
    res.status(200).send('Kijumbe Backend is running!');
});

app.get('/test-log', (req, res) => {
    console.log('--- Successfully hit /test-log route! ---');
    res.status(200).send('Test log message sent to server console.');
});

app.post('/register', async (req, res) => {
    console.log('--- Entering /register route ---');
    console.log('Received /register request. req.body:', req.body);

    const { full_name, phone_number, email, password } = req.body;

    if (!full_name || !phone_number || !email || !password) {
        return res.status(400).json({ status: 'error', message: 'All fields are required.' });
    }

    try {
        const [existingUsers] = await pool.execute(
            'SELECT id, email, phone_number FROM users WHERE email = ? OR phone_number = ?',
            [email, phone_number]
        );

        if (existingUsers.length > 0) {
            const userExistsByEmail = existingUsers.some(user => user.email === email);
            const userExistsByPhone = existingUsers.some(user => user.phone_number === phone_number);

            if (userExistsByEmail) {
                return res.status(409).json({ status: 'error', message: 'Email already registered.' });
            }
            if (userExistsByPhone) {
                return res.status(409).json({ status: 'error', message: 'Phone number already registered.' });
            }
        }

        const hashedPassword = await bcrypt.hash(password, 10);

        const [result] = await pool.execute(
            'INSERT INTO users (full_name, phone_number, email, password) VALUES (?, ?, ?, ?)',
            [full_name, phone_number, email, hashedPassword]
        );

        res.status(201).json({ status: 'success', message: 'User registered successfully!', userId: result.insertId });

    } catch (error) {
        console.error('Error during registration:', error);
        res.status(500).json({ status: 'error', message: 'Internal server error during registration.' });
    }
});

app.post('/login', async (req, res) => {
    const { identifier, password } = req.body;

    if (!identifier || !password) {
        return res.status(400).json({ status: 'error', message: 'Identifier and password are required.' });
    }

    try {
        const [users] = await pool.execute(
            'SELECT id, full_name, password FROM users WHERE email = ? OR phone_number = ?',
            [identifier, identifier]
        );

        if (users.length === 0) {
            return res.status(401).json({ status: 'error', message: 'Invalid credentials.' });
        }

        const user = users[0];
        const isMatch = await bcrypt.compare(password, user.password);

        if (!isMatch) {
            return res.status(401).json({ status: 'error', message: 'Invalid credentials.' });
        }

        res.status(200).json({
            status: 'success',
            message: 'Login successful!',
            userId: user.id,
            full_name: user.full_name
        });

    } catch (error) {
        console.error('Error during login:', error);
        res.status(500).json({ status: 'error', message: 'Internal server error during login.' });
    }
});


// Start the server
app.listen(PORT, () => {
    console.log(`Server running on port ${PORT}`);
});