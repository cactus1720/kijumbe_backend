const express = require('express');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken'); // You might need this later for authentication tokens
const pool = require('./db'); // Import the database connection pool
require('dotenv').config(); // Load environment variables

const app = express();
const PORT = process.env.PORT || 3000;

// Middleware to parse JSON bodies
app.use(express.json());

// Basic GET route for server health check
app.get('/', (req, res) => {
    console.log('Received GET request for /');
    res.status(200).send('Kijumbe Backend is running!');
});

// NEW TEST ROUTE: /test-log
app.get('/test-log', (req, res) => {
    console.log('--- Successfully hit /test-log route! ---');
    res.status(200).send('Test log message sent to server console.');
});


// Register Route
app.post('/register', async (req, res) => {
    console.log('--- Entering /register route ---');
    console.log('Received /register request. req.body:', req.body);

    const { full_name, phone_number, email, password } = req.body;

    // Basic validation
    if (!full_name || !phone_number || !email || !password) {
        return res.status(400).json({ status: 'error', message: 'All fields are required.' });
    }

    try {
        // Check if email or phone number already exists
        // --- FIX: Select email and phone_number to properly check against them ---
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

        // Hash the password
        const hashedPassword = await bcrypt.hash(password, 10); // 10 is the salt rounds

        // Insert new user into the database
        const [result] = await pool.execute(
            'INSERT INTO users (full_name, phone_number, email, password) VALUES (?, ?, ?, ?)',
            [full_name, phone_number, email, hashedPassword]
        );

        res.status(201).json({ status: 'success', message: 'User registered successfully!', userId: result.insertId });

    } catch (error) {
        console.error('Error during registration:', error);
        // This catch block will now mostly handle unexpected database errors,
        // as duplicate entries should be caught by the `existingUsers` check.
        res.status(500).json({ status: 'error', message: 'Internal server error during registration.' });
    }
});

// Login Route
app.post('/login', async (req, res) => {
    const { identifier, password } = req.body; // 'identifier' can be email or phone_number

    // Basic validation
    if (!identifier || !password) {
        return res.status(400).json({ status: 'error', message: 'Identifier and password are required.' });
    }

    try {
        // Find user by email or phone number
        const [users] = await pool.execute(
            'SELECT id, full_name, password FROM users WHERE email = ? OR phone_number = ?',
            [identifier, identifier]
        );

        if (users.length === 0) {
            return res.status(401).json({ status: 'error', message: 'Invalid credentials.' });
        }

        const user = users[0];

        // Compare provided password with hashed password
        const isMatch = await bcrypt.compare(password, user.password);

        if (!isMatch) {
            return res.status(401).json({ status: 'error', message: 'Invalid credentials.' });
        }

        // Authentication successful
        // In a real application, you would generate a JWT token here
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
