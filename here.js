const express = require('express');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const pool = require('./db'); // MySQL database connection
require('dotenv').config(); // Optional, only if you want to use .env
const axios = require("axios"); // Import axios
const btoa = require("btoa"); // Import btoa for Basic Auth encoding

// --- Beem Africa Credentials ---
const BEEM_API_KEY = "6e094e2974f9859a"; // Beem Africa API Key
const BEEM_SECRET_KEY = "NjdhOTFjYzliOWE1MGE5MWY3YzVjODk5ZDk1MzdhZjkxZWZiMDc5NDdlY2MzM2Y5MjQ2ZGU0YzZiMGJjZDE5Yw=="; // Your Beem Africa Secret Key
const BEEM_SENDER_ID = "kijumbe"; 

const app = express();
const PORT = process.env.PORT || 3000;

app.use(express.json());

// Health check
app.get('/', (req, res) => {
    console.log('Received GET request for /');
    res.status(200).send('Kijumbe Backend is running!');
});

// Test log
app.get('/test-log', (req, res) => {
    console.log('--- Successfully hit /test-log route! ---');
    res.status(200).send('Test log message sent to server console.');
});

// Utility: Generate a 6-digit verification code
function generateVerificationCode() {
    return Math.floor(100000 + Math.random() * 900000).toString();
}

// --- SEND VERIFICATION CODE ---
app.post('/send-verification-code', async (req, res) => {
    const { phone_number, context } = req.body;

    if (!phone_number) {
        return res.status(400).json({ status: 'error', message: 'Phone number is required.' });
    }

    // Beem Africa expects numbers without a leading '+', e.g., 255784825785
    // Ensure the phone number is in the correct format for Beem Africa.
    // If your client sends '+2557XXXXXXXX', you'll need to remove the '+'
    const beemPhoneNumber = phone_number.startsWith('+') ? phone_number.substring(1) : phone_number;


    if (!beemPhoneNumber.match(/^\d{10,14}$/)) { // A more flexible regex for international numbers without '+'
        return res.status(400).json({ status: 'error', message: 'Invalid phone number format. Ensure it\'s an international number without a leading + (e.g., 2557XXXXXXXX).' });
    }


    try {
        if (context === 'forgot_password') {
            const [users] = await pool.execute('SELECT id FROM users WHERE phone_number = ?', [phone_number]);
            if (users.length === 0) {
                return res.status(404).json({ status: 'error', message: 'Phone number not found.' });
            }
        }

        const verificationCode = generateVerificationCode();
        const expiresAt = new Date(Date.now() + 10 * 60 * 1000); // 10 minutes

        await pool.execute(
            'INSERT INTO verification_codes (phone_number, code, expires_at) VALUES (?, ?, ?) ON DUPLICATE KEY UPDATE code = VALUES(code), expires_at = VALUES(expires_at)',
            [phone_number, verificationCode, expiresAt]
        );

        let messageBody = '';
        switch (context) {
            case 'signin':
                messageBody = `Your sign-in code for Kijumbe is: ${verificationCode}. Expires in 10 minutes.`;
                break;
            case 'forgot_password':
                messageBody = `Your password reset code is: ${verificationCode}. Expires in 10 minutes.`;
                break;
            case 'registration':
                messageBody = `Welcome to Kijumbe! Your verification code is: ${verificationCode}.`;
                break;
            default:
                messageBody = `Your Kijumbe code is: ${verificationCode}. Expires in 10 minutes.`;
        }

        // --- Send SMS using Beem Africa API ---
        const beemAuth = btoa(`${BEEM_API_KEY}:${BEEM_SECRET_KEY}`);
        const beemApiUrl = "https://apisms.beem.africa/v1/send";

        await axios.post(
            beemApiUrl,
            {
                source_addr: BEEM_SENDER_ID,
                schedule_time: "", // Leave empty for immediate sending
                encoding: 0, // Default encoding
                message: messageBody,
                recipients: [
                    {
                        recipient_id: 1, // Unique ID for this recipient in this batch
                        dest_addr: beemPhoneNumber,
                    },
                ],
            },
            {
                headers: {
                    "Content-Type": "application/json",
                    "Authorization": `Basic ${beemAuth}`,
                },
                // If you encounter SSL certificate issues, you might need this (though it's generally not recommended for production without proper SSL handling)
                // httpsAgent: new (require('https').Agent)({ rejectUnauthorized: false }),
            }
        );


        console.log(`Sent code ${verificationCode} to ${phone_number} for ${context} using Beem Africa.`);
        res.status(200).json({ status: 'success', message: 'Verification code sent successfully!' });

    } catch (error) {
        console.error('Error sending code:', error.message);
        // Log the full error response from Beem Africa if available
        if (error.response && error.response.data) {
            console.error('Beem Africa API Error Response:', error.response.data);
        }
        res.status(500).json({ status: 'error', message: 'Failed to send verification code.' });
    }
});

// The rest of your routes (verify-code, register, login) remain unchanged
// ...

// --- VERIFY CODE ---
app.post('/verify-code', async (req, res) => {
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
            return res.status(404).json({ status: 'error', message: 'No verification code found.' });
        }

        const storedCode = results[0].code;
        const expiresAt = new Date(results[0].expires_at);

        if (code !== storedCode) {
            return res.status(401).json({ status: 'error', message: 'Invalid verification code.' });
        }

        if (new Date() > expiresAt) {
            await pool.execute('DELETE FROM verification_codes WHERE phone_number = ?', [phone_number]);
            return res.status(400).json({ status: 'error', message: 'Code expired. Please request a new one.' });
        }

        await pool.execute('DELETE FROM verification_codes WHERE phone_number = ?', [phone_number]);

        res.status(200).json({ status: 'success', message: 'Phone number verified successfully!' });

    } catch (error) {
        console.error('Error verifying code:', error.message);
        res.status(500).json({ status: 'error', message: 'Error verifying code.' });
    }
});

// --- REGISTER ---
app.post('/register', async (req, res) => {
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
        console.error('Registration error:', error.message);
        res.status(500).json({ status: 'error', message: 'Server error during registration.' });
    }
});

// --- LOGIN ---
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
        console.error('Login error:', error.message);
        res.status(500).json({ status: 'error', message: 'Server error during login.' });
    }
});

// --- START SERVER ---
app.listen(PORT, () => {
    console.log(`✅ Server running on port ${PORT}`);
});


createImageBitmap(Headersf pool.threadId( ))