const express = require('express');
const bodyParser = require('body-parser');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const cors = require('cors');
const pool = require('./db');

require('dotenv').config();

const app = express();
const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET;

// Check for critical environment variables
if (!JWT_SECRET) {
    console.error('FATAL ERROR: JWT_SECRET is not defined. Please set it in your .env file.');
    process.exit(1);
}

// Global Handlers for Uncaught Exceptions and Unhandled Rejections
process.on('uncaughtException', (err) => {
    console.error('Caught an uncaught exception:', err);
    console.error('Stack Trace:', err.stack);
    process.exit(1);
});

process.on('unhandledRejection', (reason, promise) => {
    console.error('Caught an unhandled promise rejection:', reason);
    console.error('Promise:', promise);
});

// Middlewares
app.use(cors());
app.use(bodyParser.json());

// DEBUGGING MIDDLEWARE
app.use((req, res, next) => {
    console.log(`[DEBUG] Received a request: ${req.method} ${req.originalUrl}`);
    next();
});

// Authentication Middleware with enhanced debugging
const authenticateToken = (req, res, next) => {
    console.log('--- AUTHENTICATION MIDDLEWARE ---');
    const authHeader = req.headers['authorization'];
    console.log('Authorization Header Received:', authHeader ? authHeader : 'No header received');

    const token = authHeader && authHeader.split(' ')[1];
    if (!token) {
        console.error('AUTHENTICATION FAILED: No token provided in the header.');
        return res.status(401).json({ status: 'error', message: 'Authentication token is required.' });
    }
    
    jwt.verify(token, JWT_SECRET, (err, user) => {
        if (err) {
            console.error('AUTHENTICATION FAILED: Invalid or expired token.', err.message);
            return res.status(403).json({ status: 'error', message: 'Invalid or expired token.' });
        }
        
        req.user = user;
        console.log('AUTHENTICATION SUCCESS: User ID from token:', user.id);
        console.log('----------------------------------');
        next();
    });
};

// Health Check Route
app.get('/', (req, res) => {
    console.log('--- A request was made to the root endpoint. Server is online. ---');
    res.status(200).send('Kijumbe Backend is running!');
});

// User Registration Route
app.post('/api/register', async (req, res, next) => {
    const { full_name, phone_number, email, password } = req.body;
    if (!full_name || !phone_number || !email || !password) {
        return res.status(400).json({ status: 'error', message: 'All fields are required.' });
    }
    try {
        const [existingUsers] = await pool.execute(
            'SELECT email, phone_number FROM users WHERE email = ? OR phone_number = ?',
            [email, phone_number]
        );
        if (existingUsers.length > 0) {
            const message = existingUsers.some(u => u.email === email)
                ? 'Email already registered.'
                : 'Phone number already registered.';
            return res.status(409).json({ status: 'error', message });
        }
        const hashedPassword = await bcrypt.hash(password, 10);
        const [result] = await pool.execute(
            'INSERT INTO users (full_name, phone_number, email, password) VALUES (?, ?, ?, ?)',
            [full_name, phone_number, email, hashedPassword]
        );
        res.status(201).json({ status: 'success', message: 'User registered successfully!', userId: result.insertId });
    } catch (error) {
        next(error);
    }
});

// User Login Route
app.post('/api/login', async (req, res, next) => {
    const { identifier, password } = req.body;
    if (!identifier || !password) {
        return res.status(400).json({ status: 'error', message: 'Identifier and password are required.' });
    }
    try {
        const [users] = await pool.execute(
            'SELECT id, full_name, email, phone_number, password FROM users WHERE email = ? OR phone_number = ?',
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
        const token = jwt.sign({ id: user.id }, JWT_SECRET, { expiresIn: '1h' });
        res.status(200).json({
            status: 'success',
            message: 'Login successful!',
            userId: user.id,
            full_name: user.full_name,
            email: user.email,
            phone_number: user.phone_number,
            token
        });
    } catch (error) {
        next(error);
    }
});

// Create Group Route with Transactions
app.post('/api/create-group', authenticateToken, async (req, res, next) => {
    console.log('Received request to create group with body:', req.body);
    const creator_id = req.user.id;
    const {
        group_name, contribution_amount, invitation_code, group_type, group_description,
        target_amount, contribution_frequency, loan_interest, allow_loans,
        max_members, is_private, require_approval
    } = req.body;

    if (!group_name || group_name.trim() === '' || !contribution_amount || !invitation_code || invitation_code.trim() === '') {
        return res.status(400).json({ status: 'error', message: 'Group name, contribution amount, and invitation code are required.' });
    }
    const final_contribution_amount = Number(contribution_amount);
    if (isNaN(final_contribution_amount) || final_contribution_amount <= 0) {
        return res.status(400).json({ status: 'error', message: 'Contribution amount must be a positive number.' });
    }
    const final_loan_interest = (loan_interest !== null && loan_interest !== undefined) ? Number(loan_interest) : 0.00;
    if (isNaN(final_loan_interest) || final_loan_interest < 0 || final_loan_interest > 100) {
        return res.status(400).json({ status: 'error', message: 'Loan interest must be a number between 0 and 100.' });
    }
    const final_target_amount = (target_amount !== null && target_amount !== undefined) ? Number(target_amount) : 0.00;
    if (isNaN(final_target_amount) || final_target_amount < 0) {
        return res.status(400).json({ status: 'error', message: 'Target amount must be a non-negative number.' });
    }
    const final_max_members = (max_members !== null && max_members !== undefined) ? Number(max_members) : 50;
    if (isNaN(final_max_members) || final_max_members <= 0) {
        return res.status(400).json({ status: 'error', message: 'Max members must be a positive integer.' });
    }
    const final_group_type = (group_type && group_type.trim() !== '') ? group_type : 'general';
    const final_group_description = (group_description && group_description.trim() !== '') ? group_description : null;
    const final_contribution_frequency = (contribution_frequency && contribution_frequency.trim() !== '') ? contribution_frequency : 'monthly';
    const final_allow_loans = (allow_loans !== null && allow_loans !== undefined) ? Boolean(allow_loans) : true;
    const final_is_private = (is_private !== null && is_private !== undefined) ? Boolean(is_private) : true;
    const final_require_approval = (require_approval !== null && require_approval !== undefined) ? Boolean(require_approval) : false;
    
    let connection;
    try {
        connection = await pool.getConnection();
        await connection.beginTransaction();
        console.log('Transaction started.');

        const [existingCodes] = await connection.execute(
            'SELECT id FROM `groups` WHERE invitation_code = ?',
            [invitation_code]
        );
        if (existingCodes.length > 0) {
            await connection.rollback();
            console.log('Transaction rolled back: Invitation code already exists.');
            return res.status(409).json({ status: 'error', message: 'This invitation code is already in use.' });
        }
        
        const [groupInsertResult] = await connection.execute(
            `INSERT INTO \`groups\` (
                group_name, group_type, group_description, target_amount,
                contribution_amount, contribution_frequency, loan_interest,
                allow_loans, max_members, is_private, require_approval, creator_id, invitation_code
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
            [
                group_name, final_group_type, final_group_description, final_target_amount,
                final_contribution_amount, final_contribution_frequency, final_loan_interest,
                final_allow_loans, final_max_members, final_is_private, final_require_approval, creator_id, invitation_code
            ]
        );
        const groupId = groupInsertResult.insertId;
        console.log('New group inserted with ID:', groupId);

        await connection.execute(
            'INSERT INTO group_members (group_id, user_id, role, status) VALUES (?, ?, ?, ?)',
            [groupId, creator_id, 'admin', 'active']
        );
        console.log('Creator inserted as member with ID:', creator_id);
        
        await connection.commit();
        console.log('Transaction committed successfully.');
        
        res.status(201).json({
            status: 'success',
            message: 'Group created successfully!',
            groupId: groupId,
            invitationCode: invitation_code
        });
    } catch (error) {
        if (connection) {
            console.error('An error occurred. Rolling back transaction.');
            try {
                await connection.rollback();
            } catch (rollbackError) {
                console.error('Error during transaction rollback:', rollbackError);
            }
        }
        next(error);
    } finally {
        if (connection) {
            connection.release();
            console.log('Database connection released.');
        }
    }
});

// ** NEW ROUTE TO HANDLE LOAN REQUESTS **
app.post('/api/loan-request', authenticateToken, async (req, res, next) => {
    console.log('--- POST /api/loan-request endpoint triggered ---');
    const userId = req.user.id;
    const {
        groupId, // Assuming you add a field to choose the group
        loanAmount,
        loanPurpose,
        repaymentPeriod,
        loanDescription
    } = req.body;

    // Basic validation
    if (!groupId || !loanAmount || !loanPurpose || !repaymentPeriod) {
        console.error('Loan request failed: Required fields are missing.');
        return res.status(400).json({ status: 'error', message: 'Group, loan amount, purpose, and repayment period are required.' });
    }

    try {
        // You would need a 'loans' table in your database for this.
        // Example SQL schema:
        // CREATE TABLE loans (
        //     id INT AUTO_INCREMENT PRIMARY KEY,
        //     user_id INT,
        //     group_id INT,
        //     amount DECIMAL(10, 2),
        //     purpose VARCHAR(255),
        //     repayment_period VARCHAR(50),
        //     description TEXT,
        //     status VARCHAR(50) DEFAULT 'pending',
        //     created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        // );
        const [result] = await pool.execute(
            `INSERT INTO loans (user_id, group_id, amount, purpose, repayment_period, description, status) VALUES (?, ?, ?, ?, ?, ?, 'pending')`,
            [userId, groupId, loanAmount, loanPurpose, repaymentPeriod, loanDescription]
        );

        console.log('Loan request successfully inserted with ID:', result.insertId);
        res.status(201).json({
            status: 'success',
            message: 'Loan request submitted successfully! Awaiting group approval.',
            loanId: result.insertId
        });

    } catch (error) {
        console.error('An error occurred while submitting the loan request:', error.message);
        next(error); // Pass error to the global error handler
    }
    console.log('-----------------------------------------');
});


// ** UPDATED: Get All Groups Route for a User **
// This is the correct endpoint for the mobile app to fetch all groups for a swipable card view.
app.get('/api/my-groups', authenticateToken, async (req, res, next) => {
    console.log('--- GET /api/my-groups endpoint triggered ---');
    const userId = req.user.id;
    console.log('Authenticated user ID from token:', userId);

    try {
        const [groups] = await pool.execute(
            `SELECT
                g.id, g.group_name, g.group_description, g.contribution_amount, g.is_private,
                g.group_type, g.target_amount, g.contribution_frequency, g.loan_interest,
                g.allow_loans, g.max_members, g.creator_id, g.invitation_code,
                (SELECT COUNT(*) FROM group_members WHERE group_id = g.id) AS members_count,
                (SELECT SUM(amount) FROM contributions WHERE group_id = g.id AND status = 'completed') AS current_balance,
                gm.role AS user_role, gm.status AS membership_status
            FROM \`groups\` g
            JOIN group_members gm ON g.id = gm.group_id
            WHERE gm.user_id = ?`,
            [userId]
        );
        
        console.log('Database query executed. Found', groups.length, 'groups for this user.');
        res.status(200).json(groups);
    } catch (error) {
        console.error('An error occurred while fetching groups:', error.message);
        next(error);
    }
    console.log('-----------------------------------------');
});

// ** NEW: Get a single group by ID with member count and balance **
app.get('/api/groups/:groupId', authenticateToken, async (req, res, next) => {
    const userId = req.user.id;
    const { groupId } = req.params;

    if (!groupId) {
        return res.status(400).json({ status: 'error', message: 'Group ID is required.' });
    }

    try {
        const [membership] = await pool.execute(
            'SELECT role FROM group_members WHERE group_id = ? AND user_id = ?',
            [groupId, userId]
        );

        if (membership.length === 0) {
            return res.status(403).json({ status: 'error', message: 'You do not have permission to view this group.' });
        }

        const [group] = await pool.execute(
            `SELECT
                g.id, g.group_name, g.group_description, g.contribution_amount, g.is_private,
                g.group_type, g.target_amount, g.contribution_frequency, g.loan_interest,
                g.allow_loans, g.max_members, g.creator_id, g.invitation_code,
                (SELECT COUNT(*) FROM group_members WHERE group_id = g.id) AS members_count,
                (SELECT SUM(amount) FROM contributions WHERE group_id = g.id AND status = 'completed') AS current_balance
            FROM \`groups\` g
            WHERE g.id = ?`,
            [groupId]
        );

        if (group.length === 0) {
            return res.status(404).json({ status: 'error', message: 'Group not found.' });
        }

        res.status(200).json({ status: 'success', group: group[0], user_role: membership[0].role });
    } catch (error) {
        next(error);
    }
});


// ** UPDATED: Get Group Members Route **
app.get('/api/groups/:groupId/members', authenticateToken, async (req, res, next) => {
    const userId = req.user.id;
    const { groupId } = req.params;

    try {
        const [membership] = await pool.execute(
            'SELECT 1 FROM group_members WHERE group_id = ? AND user_id = ?',
            [groupId, userId]
        );

        if (membership.length === 0) {
            return res.status(403).json({ status: 'error', message: 'You do not have permission to view this group\'s members.' });
        }

        const [members] = await pool.execute(
            `SELECT u.id, u.full_name, u.email, gm.role, gm.status
            FROM group_members gm
            JOIN users u ON gm.user_id = u.id
            WHERE gm.group_id = ?
            ORDER BY u.full_name`,
            [groupId]
        );

        res.status(200).json({ status: 'success', members });
    } catch (error) {
        next(error);
    }
});


// Delete a group by ID (only for the creator)
app.delete('/api/groups/:groupId', authenticateToken, async (req, res, next) => {
    const userId = req.user.id;
    const { groupId } = req.params;

    let connection;
    try {
        connection = await pool.getConnection();
        await connection.beginTransaction();

        const [group] = await connection.execute(
            'SELECT creator_id FROM `groups` WHERE id = ?',
            [groupId]
        );

        if (group.length === 0) {
            await connection.rollback();
            return res.status(404).json({ status: 'error', message: 'Group not found.' });
        }

        if (group[0].creator_id !== userId) {
            await connection.rollback();
            return res.status(403).json({ status: 'error', message: 'You do not have permission to delete this group.' });
        }

        await connection.execute(
            'DELETE FROM group_members WHERE group_id = ?',
            [groupId]
        );

        await connection.execute(
            'DELETE FROM `groups` WHERE id = ?',
            [groupId]
        );

        await connection.commit();
        res.status(200).json({ status: 'success', message: 'Group and all associated members deleted successfully.' });
    } catch (error) {
        if (connection) {
            await connection.rollback();
            console.error('Error during group deletion. Transaction rolled back.');
        }
        next(error);
    } finally {
        if (connection) {
            connection.release();
        }
    }
});


// Join Group Route
app.post('/api/join-group', authenticateToken, async (req, res, next) => {
    const user_id = req.user.id;
    const { invitation_code } = req.body;
    if (!invitation_code) {
        return res.status(400).json({ status: 'error', message: 'Invitation code is required.' });
    }
    try {
        const [groups] = await pool.execute(
            'SELECT id, require_approval, max_members FROM `groups` WHERE invitation_code = ?',
            [invitation_code]
        );
        if (groups.length === 0) {
            return res.status(404).json({ status: 'error', message: 'Invalid invitation code.' });
        }
        const group = groups[0];
        const group_id = group.id;
        const [existingMembers] = await pool.execute(
            'SELECT id FROM group_members WHERE group_id = ? AND user_id = ?',
            [group_id, user_id]
        );
        if (existingMembers.length > 0) {
            return res.status(409).json({ status: 'error', message: 'You are already a member of this group.' });
        }
        const [currentMemberCount] = await pool.execute(
            'SELECT COUNT(*) as count FROM group_members WHERE group_id = ?',
            [group_id]
        );
        if (currentMemberCount[0].count >= group.max_members) {
            return res.status(409).json({ status: 'error', message: 'This group has reached its maximum member limit.' });
        }
        const membershipStatus = group.require_approval ? 'pending' : 'active';
        await pool.execute(
            'INSERT INTO group_members (group_id, user_id, status) VALUES (?, ?, ?)',
            [group_id, user_id, membershipStatus]
        );
        const message = membershipStatus === 'pending'
            ? 'Request to join group sent successfully. Awaiting admin approval.'
            : 'Successfully joined the group!';
        res.status(200).json({
            status: 'success',
            message: message,
            groupId: group_id
        });
    } catch (error) {
        next(error);
    }
});

// Global Error Handler
app.use((err, req, res, next) => {
    console.error('--- Global Error Handler Catching Request ---');
    console.error('Request URL:', req.originalUrl);
    console.error('Request Method:', req.method);
    console.error('Authentication User ID:', req.user ? req.user.id : 'None');
    console.error('Error Stack Trace:', err.stack);
    console.error('---------------------------------------------');
    const statusCode = err.statusCode || 500;
    const message = err.message || 'An unexpected error occurred.';
    res.status(statusCode).json({ status: 'error', message });
});

// Start Server
app.listen(PORT, () => {
    console.log(`✅ Server running on port ${PORT}`);
});
   co