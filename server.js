// ==============================================================================
// Portfolio Express Backend Server — niteshxe.dev
// Stack: Express, MongoDB (Mongoose), Multer, express-rate-limit, EJS, Cors, Validator, Cookie-Parser
// Authentication: Secure Signed httpOnly Cookies with Timing-Safe Verification
// Comprehensive Input Sanitization & Anti-Malware / Anti-Injection Protection
// ==============================================================================

require('dotenv').config();

const express = require('express');
const cors = require('cors');
const morgan = require('morgan');
const mongoose = require('mongoose');
const multer = require('multer');
const rateLimit = require('express-rate-limit');
const cookieParser = require('cookie-parser');
const validator = require('validator');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const app = express();

// Trust reverse proxy (Cloudflare Tunnel, Coolify Traefik, reverse proxy)
// Resolves real client IP from CF-Connecting-IP / X-Forwarded-For for accurate rate-limiting
app.set('trust proxy', 1);

// Completely remove X-Powered-By header across all routes and responses
app.disable('x-powered-by');
app.use((req, res, next) => {
    res.removeHeader('X-Powered-By');
    res.removeHeader('x-powered-by');
    const originalSetHeader = res.setHeader;
    res.setHeader = function (name, value) {
        if (typeof name === 'string' && name.toLowerCase() === 'x-powered-by') {
            return;
        }
        return originalSetHeader.apply(this, arguments);
    };
    next();
});

const isProd = process.env.NODE_ENV === 'production';
const PORT = process.env.PORT || 5001;
const MONGO_URI = process.env.MONGO_URI || 'mongodb://127.0.0.1:27017/portfolio_connect';
const TURNSTILE_SECRET_KEY = process.env.TURNSTILE_SECRET_KEY || '1x00000000000000000000000000000000AA';

// Enforce strict security validation in production
if (isProd) {
    if (!process.env.ADMIN_PASSWORD || process.env.ADMIN_PASSWORD === 'admin1234') {
        console.error('[FATAL SECURITY ERROR] Refusing to start in production with default/weak ADMIN_PASSWORD.');
        process.exit(1);
    }
    if (!process.env.SESSION_SECRET || process.env.SESSION_SECRET.length < 32) {
        console.error('[FATAL SECURITY ERROR] Refusing to start in production without strong SESSION_SECRET (>= 32 chars).');
        process.exit(1);
    }
}

// Admin Credentials & Session Signing Key
const ADMIN_USERNAME = process.env.ADMIN_USERNAME || 'niteshxe';
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || 'admin1234';
const SESSION_SECRET = process.env.SESSION_SECRET || crypto.randomBytes(32).toString('hex');

/**
 * Validates admin credentials using timing-safe comparisons.
 * Supports both modern scrypt salted hashes (ADMIN_PASSWORD_HASH="salt:hexHash")
 * and constant-time string comparison for ADMIN_PASSWORD.
 */
function verifyAdminCredentials(username, password) {
    if (!username || typeof username !== 'string' || !password || typeof password !== 'string') {
        return false;
    }

    const bufUserProvided = Buffer.from(username.trim());
    const bufUserExpected = Buffer.from(ADMIN_USERNAME);
    const isUserValid = bufUserProvided.length === bufUserExpected.length &&
        crypto.timingSafeEqual(bufUserProvided, bufUserExpected);

    let isPassValid = false;

    if (process.env.ADMIN_PASSWORD_HASH) {
        const parts = process.env.ADMIN_PASSWORD_HASH.split(':');
        if (parts.length === 2) {
            const [salt, expectedHash] = parts;
            try {
                const derivedKey = crypto.scryptSync(password, salt, 64).toString('hex');
                const bufDerived = Buffer.from(derivedKey, 'utf8');
                const bufExpected = Buffer.from(expectedHash, 'utf8');
                isPassValid = bufDerived.length === bufExpected.length &&
                    crypto.timingSafeEqual(bufDerived, bufExpected);
            } catch {
                isPassValid = false;
            }
        }
    }

    if (!isPassValid) {
        const bufPassProvided = Buffer.from(password);
        const bufPassExpected = Buffer.from(ADMIN_PASSWORD);
        isPassValid = bufPassProvided.length === bufPassExpected.length &&
            crypto.timingSafeEqual(bufPassProvided, bufPassExpected);
    }

    return isUserValid && isPassValid;
}

// ==============================================================================
// Security Helpers: Authentication & Session Token Generation
// ==============================================================================

/**
 * Creates an HMAC-SHA256 signed session token
 */
function createSessionToken(username) {
    const payload = JSON.stringify({
        user: username,
        exp: Date.now() + 24 * 60 * 60 * 1000 // Valid for 24 hours
    });
    const base64Data = Buffer.from(payload).toString('base64url');
    const signature = crypto.createHmac('sha256', SESSION_SECRET).update(base64Data).digest('hex');
    return `${base64Data}.${signature}`;
}

/**
 * Validates HMAC signature and expiration using timing-safe comparison
 */
function verifySessionToken(token) {
    if (!token || typeof token !== 'string') return null;
    const parts = token.split('.');
    if (parts.length !== 2) return null;

    const [base64Data, providedSig] = parts;
    const expectedSig = crypto.createHmac('sha256', SESSION_SECRET).update(base64Data).digest('hex');

    // Constant-time signature comparison to defeat side-channel timing attacks
    const bufProvided = Buffer.from(providedSig, 'utf8');
    const bufExpected = Buffer.from(expectedSig, 'utf8');
    if (bufProvided.length !== bufExpected.length || !crypto.timingSafeEqual(bufProvided, bufExpected)) {
        return null;
    }

    try {
        const payload = JSON.parse(Buffer.from(base64Data, 'base64url').toString('utf8'));
        if (payload.exp && payload.exp > Date.now()) {
            return payload;
        }
    } catch {
        return null;
    }
    return null;
}

/**
 * Generates an HMAC-SHA256 CSRF token tied to the user's session
 */
function generateCsrfToken(sessionToken) {
    if (!sessionToken || typeof sessionToken !== 'string') return '';
    return crypto.createHmac('sha256', SESSION_SECRET).update(`csrf:${sessionToken}`).digest('hex');
}

/**
 * Timing-safe verification of CSRF token
 */
function verifyCsrfToken(sessionToken, providedCsrf) {
    if (!sessionToken || !providedCsrf || typeof providedCsrf !== 'string') return false;
    const expected = generateCsrfToken(sessionToken);
    const bufExpected = Buffer.from(expected, 'utf8');
    const bufProvided = Buffer.from(providedCsrf, 'utf8');
    return bufExpected.length === bufProvided.length && crypto.timingSafeEqual(bufExpected, bufProvided);
}

/**
 * Dashboard Authentication Guard Middleware
 */
function requireAuth(req, res, next) {
    const sessionCookie = req.cookies?.admin_session;
    const session = verifySessionToken(sessionCookie);

    if (!session) {
        if (req.xhr || req.headers.accept?.includes('application/json')) {
            return res.status(401).json({ success: false, message: 'Unauthorized. Please sign in.' });
        }
        return res.redirect('/login?error=Please+sign+in+to+access+the+dashboard');
    }

    req.user = session.user;
    next();
}

// ==============================================================================
// Security Helpers: Input Sanitization & Anti-Injection
// ==============================================================================

/**
 * Strips MongoDB operator keys ($gt, $ne, $where, etc.) and keys containing '.'
 * to prevent NoSQL query injection attacks.
 */
function sanitizeNoSQL(input) {
    if (input && typeof input === 'object') {
        if (Array.isArray(input)) {
            return input.map(sanitizeNoSQL);
        }
        const clean = {};
        for (const [key, value] of Object.entries(input)) {
            if (!key.startsWith('$') && !key.includes('.')) {
                clean[key] = sanitizeNoSQL(value);
            }
        }
        return clean;
    }
    return input;
}

/**
 * Sanitizes plain text input:
 * - Strips null bytes (\0) and unprintable ASCII control characters
 * - Strips script tags, HTML tags, event handlers (onerror=, onload=), and dangerous URI schemes (javascript:, data:)
 * - Normalizes Unicode (NFKC)
 * - Trims and clamps to maxLength
 */
function sanitizeText(input, maxLength = 1000, options = {}) {
    if (typeof input !== 'string') return '';

    let str = input.normalize('NFKC').replace(/\0/g, '');

    if (options.allowNewlines) {
        str = str.replace(/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/g, '');
    } else {
        str = str.replace(/[\x00-\x1F\x7F]/g, '');
    }

    // Strip active script injections
    str = str.replace(/<script\b[^<]*(?:(?!<\/script>)<[^<]*)*<\/script>/gi, '');
    str = str.replace(/<iframe\b[^<]*(?:(?!<\/iframe>)<[^<]*)*<\/iframe>/gi, '');
    str = str.replace(/<object\b[^<]*(?:(?!<\/object>)<[^<]*)*<\/object>/gi, '');
    str = str.replace(/<embed\b[^<]*(?:(?!<\/embed>)<[^<]*)*<\/embed>/gi, '');
    str = str.replace(/javascript\s*:/gi, '');
    str = str.replace(/vbscript\s*:/gi, '');
    str = str.replace(/data\s*:\s*text\/html/gi, '');
    str = str.replace(/\bon\w+\s*=/gi, '');

    // Strip remaining HTML tags
    str = str.replace(/<[^>]*>?/gm, '');

    return str.trim().substring(0, maxLength);
}

// Banned executable & script file extensions
const BANNED_EXTENSIONS_REGEX = /(\.(exe|bat|cmd|sh|php|phtml|php[0-9]|py|rb|pl|cgi|jar|vbs|ps1|js|mjs|html|htm|shtml|svg|xml|xhtml|swf|apk|dll|so|com|scr|msi))(\.|$)/i;

// Whitelist of strictly allowed final extensions
const ALLOWED_EXTENSIONS = ['.pdf', '.doc', '.docx', '.txt', '.png', '.jpg', '.jpeg', '.webp'];

/**
 * Deep Binary Magic Number Inspection
 */
function verifyFileSignature(filePath, extension) {
    const buffer = Buffer.alloc(32);
    let fd;
    try {
        fd = fs.openSync(filePath, 'r');
        fs.readSync(fd, buffer, 0, 32, 0);
    } catch {
        return false;
    } finally {
        if (fd !== undefined) fs.closeSync(fd);
    }

    const hex = buffer.toString('hex').toLowerCase();

    switch (extension) {
        case '.pdf':
            return buffer.subarray(0, 5).toString('ascii') === '%PDF-';

        case '.png':
            return hex.startsWith('89504e470d0a1a0a');

        case '.jpg':
        case '.jpeg':
            return hex.startsWith('ffd8ff');

        case '.webp':
            return buffer.subarray(0, 4).toString('ascii') === 'RIFF' &&
                buffer.subarray(8, 12).toString('ascii') === 'WEBP';

        case '.docx':
            return hex.startsWith('504b0304');

        case '.doc':
            return hex.startsWith('d0cf11e0a1b11ae1');

        case '.txt':
            if (buffer.subarray(0, 2).toString('ascii') === 'MZ') return false;
            if (buffer.subarray(0, 4).toString('ascii') === '\x7fELF') return false;
            if (buffer.subarray(0, 2).toString('ascii') === '#!') return false;
            for (let i = 0; i < 32; i++) {
                if (buffer[i] === 0) return false;
            }
            return true;

        default:
            return false;
    }
}

// ==============================================================================
// Uploads Directory Setup & Multer Storage Configuration
// ==============================================================================
const UPLOADS_DIR = path.join(__dirname, 'uploads');
if (!fs.existsSync(UPLOADS_DIR)) {
    fs.mkdirSync(UPLOADS_DIR, { recursive: true });
}

const storage = multer.diskStorage({
    destination: (req, file, cb) => {
        cb(null, UPLOADS_DIR);
    },
    filename: (req, file, cb) => {
        const randomToken = crypto.randomBytes(16).toString('hex');
        const ext = path.extname(file.originalname).toLowerCase();
        cb(null, `${Date.now()}_${randomToken}${ext}`);
    }
});

const upload = multer({
    storage,
    limits: {
        fileSize: 5 * 1024 * 1024, // 5 MB max
        files: 1
    },
    fileFilter: (req, file, cb) => {
        const rawName = file.originalname || '';

        if (rawName.includes('..') || rawName.includes('/') || rawName.includes('\\') || rawName.includes('\0')) {
            return cb(new Error('Invalid filename: Path traversal attempt detected.'));
        }

        if (BANNED_EXTENSIONS_REGEX.test(rawName)) {
            return cb(new Error('Security violation: Dangerous file extension detected.'));
        }

        const ext = path.extname(rawName).toLowerCase();
        if (!ALLOWED_EXTENSIONS.includes(ext)) {
            return cb(new Error('Invalid file type. Allowed formats: PDF, DOC, DOCX, TXT, PNG, JPG, WEBP.'));
        }

        cb(null, true);
    }
});

// Dedicated Project Image Storage & Upload Handler
const PROJECTS_UPLOADS_DIR = path.join(UPLOADS_DIR, 'projects');
if (!fs.existsSync(PROJECTS_UPLOADS_DIR)) {
    fs.mkdirSync(PROJECTS_UPLOADS_DIR, { recursive: true });
}

const projectStorage = multer.diskStorage({
    destination: (req, file, cb) => {
        cb(null, PROJECTS_UPLOADS_DIR);
    },
    filename: (req, file, cb) => {
        const randomToken = crypto.randomBytes(8).toString('hex');
        const ext = path.extname(file.originalname).toLowerCase();
        cb(null, `proj_${Date.now()}_${randomToken}${ext}`);
    }
});

const uploadProjectImage = multer({
    storage: projectStorage,
    limits: {
        fileSize: 10 * 1024 * 1024 // 10MB max for project imagery
    },
    fileFilter: (req, file, cb) => {
        const rawName = file.originalname || '';
        if (rawName.includes('..') || rawName.includes('/') || rawName.includes('\\') || rawName.includes('\0')) {
            return cb(new Error('Invalid filename: Path traversal attempt.'));
        }
        const ext = path.extname(rawName).toLowerCase();
        const allowedImageExts = ['.png', '.jpg', '.jpeg', '.webp'];
        if (!allowedImageExts.includes(ext)) {
            return cb(new Error('Invalid image format. Allowed formats: PNG, JPG, JPEG, WEBP.'));
        }
        cb(null, true);
    }
});

// ==============================================================================
// View Engine (EJS for Admin Dashboard & Login)
// ==============================================================================
app.set('view engine', 'ejs');
app.set('views', path.join(__dirname, 'views'));

// ==============================================================================
// Middleware: Security Headers, NoSQL Sanitizer & Logging
// ==============================================================================
app.use((req, res, next) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('X-Frame-Options', 'DENY');
    res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
    res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
    if (isProd && req.secure) {
        res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
    }
    next();
});

// Content-Security-Policy on HTML endpoints (/login, /dashboard)
app.use(['/dashboard', '/login'], (req, res, next) => {
    res.setHeader(
        'Content-Security-Policy',
        "default-src 'self'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com https://cdn.jsdelivr.net; font-src 'self' https://fonts.gstatic.com https://cdn.jsdelivr.net data:; img-src 'self' data: https:; script-src 'self' 'unsafe-inline'; frame-ancestors 'none'; form-action 'self';"
    );
    next();
});

app.use(morgan('dev'));
app.use(express.json({ limit: '1mb' }));
app.use(express.urlencoded({ extended: true, limit: '1mb' }));
app.use(cookieParser(SESSION_SECRET));

// Global NoSQL sanitization middleware
app.use((req, res, next) => {
    if (req.body) req.body = sanitizeNoSQL(req.body);
    if (req.query) req.query = sanitizeNoSQL(req.query);
    if (req.params) req.params = sanitizeNoSQL(req.params);
    next();
});

// CORS Configuration (Supports same-origin requests, configured frontend origins, and HTTPS subdomains)
const envOrigins = [process.env.FRONTEND_URL, process.env.ALLOWED_ORIGINS, process.env.COOLIFY_URL]
    .filter(Boolean)
    .flatMap((val) => val.split(','))
    .map((val) => val.trim().replace(/\/+$/, ''))
    .filter(Boolean);

const allowedOrigins = new Set([
    'https://niteshxe.dev',
    'https://www.niteshxe.dev',
    'http://localhost:5000',
    'http://127.0.0.1:5000',
    'http://localhost:3000',
    'http://127.0.0.1:3000',
    'http://localhost:5500',
    ...envOrigins
]);

function isOriginAllowed(req, origin) {
    if (!origin) return true;

    const normalizedOrigin = origin.trim().replace(/\/+$/, '');
    if (allowedOrigins.has(normalizedOrigin) || process.env.NODE_ENV !== 'production') {
        return true;
    }

    try {
        const parsedOrigin = new URL(normalizedOrigin);

        // Allow same-origin and same-host browser requests (including port-stripping reverse proxies)
        const forwardedHost = typeof req.headers['x-forwarded-host'] === 'string'
            ? req.headers['x-forwarded-host'].split(',')[0].trim()
            : '';
        const requestHost = (forwardedHost || req.headers.host || '').toLowerCase();
        const requestHostname = requestHost.split(':')[0];
        if (requestHost && (parsedOrigin.host.toLowerCase() === requestHost || parsedOrigin.hostname.toLowerCase() === requestHostname)) {
            return true;
        }

        // Allow HTTPS subdomains under niteshxe.dev (e.g., ui.niteshxe.dev, portfolio.niteshxe.dev)
        if (parsedOrigin.protocol === 'https:' && parsedOrigin.hostname.endsWith('.niteshxe.dev')) {
            return true;
        }
    } catch {
        return false;
    }

    return false;
}

const apiCorsMiddleware = cors((req, callback) => {
    const origin = req.headers.origin;
    if (isOriginAllowed(req, origin)) {
        return callback(null, {
            origin: true,
            methods: ['GET', 'POST', 'OPTIONS'],
            allowedHeaders: ['Content-Type', 'Accept', 'Authorization']
        });
    }
    return callback(new Error('CORS policy: origin not allowed'), { origin: false });
});

// Apply CORS strictly to public API and media endpoints (never block same-origin /login or /dashboard forms)
app.use('/api', apiCorsMiddleware);
app.use('/resume.pdf', apiCorsMiddleware);
app.use('/uploads/projects', apiCorsMiddleware);

// Rate Limiting for Contact Submissions
const connectLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    max: 20,
    standardHeaders: true,
    legacyHeaders: false,
    message: {
        success: false,
        message: 'Too many requests from this IP. Please wait a few minutes before trying again.'
    }
});

// Rate Limiting for Public API Endpoints (e.g., /api/projects, text APIs)
const apiLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    max: 120, // 120 requests per 15 minutes per IP
    standardHeaders: true,
    legacyHeaders: false,
    message: {
        success: false,
        message: 'Too many API requests. Please wait a few moments before trying again.'
    }
});

// Rate Limiting for Login Attempts (Protects against brute force)
const loginLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    max: 8, // max 8 attempts per 15 min
    standardHeaders: true,
    legacyHeaders: false,
    handler: (req, res) => {
        res.status(429).render('login', {
            error: 'Too many failed login attempts. Please wait 15 minutes before trying again.'
        });
    }
});

// ==============================================================================
// MongoDB Connection & Model
// ==============================================================================
const contactSchema = new mongoose.Schema({
    name: { type: String, required: true, trim: true, maxlength: 100 },
    email: { type: String, required: true, trim: true, lowercase: true, maxlength: 120 },
    message: { type: String, required: true, trim: true, maxlength: 3000 },
    attachment: {
        filename: String,
        originalName: String,
        path: String,
        size: Number,
        mimetype: String
    },
    captchaVerified: { type: Boolean, default: false },
    ip: { type: String },
    userAgent: { type: String },
    createdAt: { type: Date, default: Date.now }
});

const Contact = mongoose.model('Contact', contactSchema);

// ==============================================================================
// Project Schema & Model (Dynamic Portfolio Projects)
// ==============================================================================
const projectSchema = new mongoose.Schema({
    title: { type: String, required: true, trim: true, maxlength: 120 },
    description: { type: String, required: true, trim: true, maxlength: 1000 },
    year: { type: String, default: '2025', trim: true, maxlength: 20 },
    category: { type: String, default: 'Full Stack', trim: true, maxlength: 80 },
    tags: [{ type: String, trim: true, maxlength: 40 }],
    link: { type: String, default: '#', trim: true, maxlength: 500 },
    github: { type: String, default: '', trim: true, maxlength: 500 },
    image: { type: String, required: true, trim: true },
    featured: { type: Boolean, default: false },
    order: { type: Number, default: 0 },
    createdAt: { type: Date, default: Date.now },
    updatedAt: { type: Date, default: Date.now }
});

const Project = mongoose.model('Project', projectSchema);

// Seed Initial Projects in MongoDB if Collection is Empty
async function seedDefaultProjects() {
    try {
        const count = await Project.countDocuments();
        if (count === 0) {
            console.log('[Database] Seeding initial projects into MongoDB...');
            const defaultProjects = [
                {
                    title: 'Code Editor',
                    description: 'An in-browser code editor powered by Monaco, code execution, and OpenSource AI agents.',
                    year: '2025',
                    category: 'Developer Tooling & Cloud IDE',
                    tags: ['Monaco', 'React', 'Docker', 'AI Agents'],
                    link: 'https://codeeditor.niteshxe.dev',
                    github: 'https://github.com/niteshxedev-byte',
                    image: '/uploads/projects/codeEditor.webp',
                    featured: true,
                    order: 1
                },
                {
                    title: 'Hyperion Canvas',
                    description: 'A high-performance infinite workspace for vector layout and visual scripting. Features WebGL-accelerated rendering, sub-pixel transform smoothing, and collaborative synchronization.',
                    year: '2025',
                    category: 'Interactive Web Application',
                    tags: ['WebGL', 'TypeScript', 'Canvas API'],
                    link: 'https://github.com/niteshxedev-byte',
                    github: 'https://github.com/niteshxedev-byte',
                    image: '/uploads/projects/hyperion.webp',
                    featured: false,
                    order: 2
                },
                {
                    title: 'KRONOS Cloud CLI',
                    description: 'Autonomous edge container orchestrator and CLI utility for microVM lifecycle management, zero-downtime Canary rollout deployments, and dynamic routing over eBPF pipelines.',
                    year: '2024',
                    category: 'Distributed Systems & CLI',
                    tags: ['Go', 'Docker', 'gRPC', 'eBPF'],
                    link: 'https://github.com/niteshxedev-byte',
                    github: 'https://github.com/niteshxedev-byte',
                    image: '/uploads/projects/kronos.webp',
                    featured: false,
                    order: 3
                },
                {
                    title: 'LangFlow Agent Hub',
                    description: 'Visual workflow builder and evaluation playground for multi-agent LLM systems with real-time token streaming, tool-calling graphs, and vector similarity benchmarks.',
                    year: '2024',
                    category: 'Generative AI & LLM Systems',
                    tags: ['LangChain', 'Python', 'FastAPI', 'Redis'],
                    link: 'https://github.com/niteshxedev-byte',
                    github: 'https://github.com/niteshxedev-byte',
                    image: '/uploads/projects/langflow.webp',
                    featured: false,
                    order: 4
                },
                {
                    title: 'Prism Design System',
                    description: 'Comprehensive accessible UI component framework engineered with zero runtime CSS dependencies, strict WCAG 2.2 AAA color contrast compliance, and sub-millisecond paint intervals.',
                    year: '2024',
                    category: 'Design Systems & UI Engineering',
                    tags: ['Web Components', 'CSS Layouts', 'A11y'],
                    link: 'https://github.com/niteshxedev-byte',
                    github: 'https://github.com/niteshxedev-byte',
                    image: '/uploads/projects/prism.webp',
                    featured: false,
                    order: 5
                },
                {
                    title: 'Nexus Gateway',
                    description: 'Low-latency reverse proxy and token-bucket rate limiting gateway handling high-throughput asynchronous WebSockets and protocol negotiation across federated microservices.',
                    year: '2023',
                    category: 'Network Infrastructure & Proxy',
                    tags: ['Node.js', 'Socket.IO', 'Express', 'JWT'],
                    link: 'https://github.com/niteshxedev-byte',
                    github: 'https://github.com/niteshxedev-byte',
                    image: '/uploads/projects/nexus.webp',
                    featured: false,
                    order: 6
                },
                {
                    title: 'Pulse ECE Telemetry',
                    description: 'Embedded IoT telemetry dashboard streaming sensor telemetry over MQTT to a distributed visual grid with automated fault threshold alerting and FPGA hardware loop testing.',
                    year: '2023',
                    category: 'Embedded Systems & Hardware',
                    tags: ['MQTT', 'C++', 'ESP32', 'Chart.js'],
                    link: 'https://github.com/niteshxedev-byte',
                    github: 'https://github.com/niteshxedev-byte',
                    image: '/uploads/projects/pulse.webp',
                    featured: false,
                    order: 7
                }
            ];
            await Project.insertMany(defaultProjects);
            console.log('[Database] Seeded 7 portfolio projects.');
        }
    } catch (err) {
        console.error('[Database] Project seeding error:', err.message);
    }
}

let isMongoConnected = false;
mongoose.connect(MONGO_URI, { serverSelectionTimeoutMS: 3000 })
    .then(async () => {
        isMongoConnected = true;
        console.log('[Database] Successfully connected to MongoDB:', MONGO_URI);
        await seedDefaultProjects();
    })
    .catch((err) => {
        isMongoConnected = false;
        console.error('[Database] MongoDB connection error:', err.message);
    });

// ==============================================================================
// Cloudflare Turnstile Verification Helper
// ==============================================================================
async function verifyTurnstile(token, ip) {
    // Development / Localhost Fallback:
    // If in development and using test/dummy credentials, allow submission so local testing isn't blocked
    const isTestKey = !TURNSTILE_SECRET_KEY || TURNSTILE_SECRET_KEY.startsWith('1x0000');
    if (process.env.NODE_ENV !== 'production' && isTestKey) {
        if (!token || token === 'TEST_PASS_TOKEN' || token === 'XXXX.DUMMY.TOKEN.XXXX' || token.startsWith('1x0000')) {
            console.log('[Turnstile] Dev mode: accepted submission with test credentials.');
            return { success: true, bypass: true };
        }
    }

    if (!token) {
        return { success: false, message: 'Security verification (Turnstile CAPTCHA) token is missing.' };
    }

    if ((token === 'TEST_PASS_TOKEN' || token === 'XXXX.DUMMY.TOKEN.XXXX' || token.startsWith('1x0000')) && process.env.NODE_ENV !== 'production') {
        return { success: true, bypass: true };
    }

    try {
        const formData = new URLSearchParams();
        formData.append('secret', TURNSTILE_SECRET_KEY);
        formData.append('response', token);
        if (ip) formData.append('remoteip', ip);

        const res = await fetch('https://challenges.cloudflare.com/turnstile/v0/siteverify', {
            method: 'POST',
            body: formData,
            headers: {
                'Content-Type': 'application/x-www-form-urlencoded'
            }
        });

        const data = await res.json();
        if (data.success) {
            return { success: true, data };
        } else {
            console.warn('[Turnstile] Verification failed with codes:', data['error-codes']);
            return {
                success: false,
                message: 'Captcha verification failed. Please complete the security challenge.',
                codes: data['error-codes']
            };
        }
    } catch (err) {
        console.error('[Turnstile] Network verification error:', err);
        if (process.env.NODE_ENV !== 'production') {
            console.warn('[Turnstile] Dev mode fallback: allowing submission due to network error.');
            return { success: true, devFallback: true };
        }
        return { success: false, message: 'Security verification service temporarily unreachable.' };
    }
}

// Upload Middleware with Multer Error Trapping
function handleUpload(req, res, next) {
    upload.single('attachment')(req, res, function (err) {
        if (err instanceof multer.MulterError) {
            if (err.code === 'LIMIT_FILE_SIZE') {
                return res.status(400).json({
                    success: false,
                    message: 'Attached file exceeds the 5MB size limit.'
                });
            }
            return res.status(400).json({
                success: false,
                message: `Upload error: ${err.message}`
            });
        } else if (err) {
            return res.status(400).json({
                success: false,
                message: err.message
            });
        }
        next();
    });
}

// Contact Submission Handler
async function handleContactSubmission(req, res) {
    const uploadedFilePath = req.file ? req.file.path : null;

    const cleanupUploadedFile = () => {
        if (uploadedFilePath && fs.existsSync(uploadedFilePath)) {
            try { fs.unlinkSync(uploadedFilePath); } catch { }
        }
    };

    try {
        const body = req.body || {};
        const rawName = body.name;
        const rawEmail = body.email;
        const rawMessage = body.body || body.message;
        const captchaToken = body['cf-turnstile-response'] ||
            body.turnstileToken ||
            body['g-recaptcha-response'];

        const rawForwarded = req.headers['cf-connecting-ip'] ||
            req.ip ||
            (typeof req.headers['x-forwarded-for'] === 'string' ? req.headers['x-forwarded-for'].split(',')[0].trim() : req.socket?.remoteAddress);
        const clientIp = typeof rawForwarded === 'string' ? rawForwarded.trim() : 'unknown';

        // 1. Text Input Validation & Sanitization
        if (!rawName || typeof rawName !== 'string' || rawName.trim().length < 2) {
            cleanupUploadedFile();
            return res.status(400).json({
                success: false,
                message: 'Name is required and must be at least 2 characters.'
            });
        }

        const cleanName = sanitizeText(rawName, 100, { allowNewlines: false });
        if (cleanName.length < 2) {
            cleanupUploadedFile();
            return res.status(400).json({
                success: false,
                message: 'Please provide a valid name without special script characters.'
            });
        }

        if (!rawEmail || typeof rawEmail !== 'string') {
            cleanupUploadedFile();
            return res.status(400).json({
                success: false,
                message: 'Please provide a valid email address.'
            });
        }

        const trimmedEmail = rawEmail.trim().replace(/[\r\n]/g, '');
        if (!validator.isEmail(trimmedEmail, { allow_utf8_local_part: false }) || trimmedEmail.length > 120) {
            cleanupUploadedFile();
            return res.status(400).json({
                success: false,
                message: 'Please provide a valid, properly formatted email address.'
            });
        }
        const cleanEmail = validator.normalizeEmail(trimmedEmail) || trimmedEmail.toLowerCase();

        if (!rawMessage || typeof rawMessage !== 'string' || rawMessage.trim().length < 5) {
            cleanupUploadedFile();
            return res.status(400).json({
                success: false,
                message: 'Message is required and must be at least 5 characters.'
            });
        }

        const cleanMessage = sanitizeText(rawMessage, 3000, { allowNewlines: true });
        if (cleanMessage.length < 5) {
            cleanupUploadedFile();
            return res.status(400).json({
                success: false,
                message: 'Message contains invalid or restricted script code.'
            });
        }

        // 2. Cloudflare Turnstile Verification
        const captchaResult = await verifyTurnstile(captchaToken, clientIp);
        if (!captchaResult.success) {
            cleanupUploadedFile();
            return res.status(400).json({
                success: false,
                message: captchaResult.message || 'Captcha verification failed. Please complete the security check.'
            });
        }

        // 3. Deep File Signature Verification
        let attachmentData = null;
        if (req.file) {
            const ext = path.extname(req.file.originalname).toLowerCase();
            const isSignatureValid = verifyFileSignature(req.file.path, ext);

            if (!isSignatureValid) {
                cleanupUploadedFile();
                console.warn(`[Security Alert] Rejected file upload due to signature mismatch: ${req.file.originalname} as ${ext}`);
                return res.status(400).json({
                    success: false,
                    message: 'Security check failed: File binary content does not match its claimed type.'
                });
            }

            const sanitizedOriginalName = path.basename(req.file.originalname)
                .replace(/[^a-zA-Z0-9._-]/g, '_')
                .substring(0, 80);

            attachmentData = {
                filename: req.file.filename,
                originalName: sanitizedOriginalName,
                path: `/uploads/${req.file.filename}`,
                size: req.file.size,
                mimetype: req.file.mimetype
            };
        }

        // 4. Save Sanitized Entry to MongoDB
        const contactData = {
            name: cleanName,
            email: cleanEmail,
            message: cleanMessage,
            attachment: attachmentData,
            captchaVerified: true,
            ip: clientIp,
            userAgent: sanitizeText(req.headers['user-agent'] || 'unknown', 250, { allowNewlines: false }),
            createdAt: new Date()
        };

        const savedContact = await Contact.create(contactData);
        console.log(`[Contact] Sanitized inquiry stored: ${savedContact.name} <${savedContact.email}> (ID: ${savedContact._id})`);

        return res.status(201).json({
            success: true,
            message: 'Thank you! Your message has been sent successfully.',
            id: savedContact._id
        });
    } catch (error) {
        console.error('[Contact Error]:', error);
        cleanupUploadedFile();
        return res.status(500).json({
            success: false,
            message: 'An error occurred while saving your inquiry. Please try again or email hello@niteshxe.dev'
        });
    }
}

// ==============================================================================
// Authentication Routes (/login, /logout)
// ==============================================================================

// GET /login — Display Admin Sign-In Page
app.get('/login', (req, res) => {
    const session = verifySessionToken(req.cookies?.admin_session);
    if (session) {
        return res.redirect('/dashboard');
    }
    const rawError = req.query.error;
    const error = typeof rawError === 'string' ? sanitizeText(rawError, 100) : null;
    res.render('login', { error });
});

// POST /login — Authenticate Administrator Credentials
app.post('/login', loginLimiter, (req, res) => {
    const rawUsername = req.body.username;
    const rawPassword = req.body.password;

    const username = typeof rawUsername === 'string' ? rawUsername.trim() : '';
    const password = typeof rawPassword === 'string' ? rawPassword : '';

    if (verifyAdminCredentials(username, password)) {
        const token = createSessionToken(username);

        res.cookie('admin_session', token, {
            httpOnly: true,
            secure: req.secure,
            sameSite: 'lax',
            maxAge: 24 * 60 * 60 * 1000 // 24 hours
        });

        console.log(`[Auth] Administrator '${username}' logged in successfully from IP: ${req.ip}`);
        return res.redirect('/dashboard');
    } else {
        console.warn(`[Auth Warning] Failed login attempt for user: '${username}' from IP: ${req.ip}`);
        return res.status(401).render('login', {
            error: 'Invalid username or password.'
        });
    }
});

// POST /logout — Secure Session Invalidation (Protected by requireAuth & CSRF verification)
app.post('/logout', requireAuth, (req, res) => {
    const sessionToken = req.cookies?.admin_session;
    const providedCsrf = req.body?._csrf || req.headers['x-csrf-token'];

    if (!verifyCsrfToken(sessionToken, providedCsrf)) {
        return res.status(403).send('Forbidden: Invalid or missing CSRF token.');
    }

    res.clearCookie('admin_session', {
        httpOnly: true,
        secure: req.secure,
        sameSite: 'lax'
    });
    res.redirect('/login');
});

// GET /logout — Safe redirect if accessed directly
app.get('/logout', (req, res) => {
    const session = verifySessionToken(req.cookies?.admin_session);
    if (session) {
        return res.redirect('/dashboard');
    }
    res.redirect('/login');
});

// ==============================================================================
// Protected Dashboard & Management Routes
// ==============================================================================

// GET /dashboard — Admin Command Center (Protected by requireAuth)
app.get('/dashboard', requireAuth, async (req, res) => {
    try {
        const [contacts, projects] = await Promise.all([
            Contact.find().sort({ createdAt: -1 }),
            Project.find().sort({ order: 1, createdAt: -1 })
        ]);

        const now = new Date();
        const startOfToday = new Date(now.getFullYear(), now.getMonth(), now.getDate());

        const stats = {
            totalCount: contacts.length,
            todayCount: contacts.filter(c => new Date(c.createdAt) >= startOfToday).length,
            attachmentsCount: contacts.filter(c => c.attachment && c.attachment.filename).length,
            verifiedCount: contacts.filter(c => c.captchaVerified).length
        };

        const projectStats = {
            totalCount: projects.length,
            featuredCount: projects.filter(p => p.featured).length,
            liveCount: projects.filter(p => p.link && p.link !== '#').length
        };

        const csrfToken = generateCsrfToken(req.cookies?.admin_session);
        const activeTab = req.query.tab === 'projects' ? 'projects' : (req.query.tab === 'resume' ? 'resume' : 'inquiries');
        const successMsg = typeof req.query.success === 'string' ? sanitizeText(req.query.success, 100) : null;
        const errorMsg = typeof req.query.error === 'string' ? sanitizeText(req.query.error, 100) : null;

        // Inspect Active Resume File Status
        const activeResumePath = resolveActiveResumePath();
        const resumeInfo = {
            exists: false,
            filename: 'Nitesh Kumar Vashisht Resume.pdf',
            sizeFormatted: '0 KB',
            updatedAt: 'Not Found',
            url: '/resume.pdf'
        };

        if (activeResumePath && fs.existsSync(activeResumePath)) {
            const stat = fs.statSync(activeResumePath);
            resumeInfo.exists = true;
            resumeInfo.sizeFormatted = `${(stat.size / 1024).toFixed(1)} KB`;
            resumeInfo.updatedAt = stat.mtime.toLocaleDateString('en-US', {
                year: 'numeric', month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit'
            });
        }

        res.render('dashboard', {
            contacts,
            projects,
            stats,
            projectStats,
            resumeInfo,
            activeTab,
            successMsg,
            errorMsg,
            user: req.user || ADMIN_USERNAME,
            csrfToken,
            siteKey: process.env.TURNSTILE_SITE_KEY || '1x00000000000000000000AA'
        });
    } catch (err) {
        console.error('[Dashboard Error]:', err);
        res.status(500).send('An unexpected error occurred while loading the dashboard.');
    }
});

// POST /dashboard/delete/:id — Delete Inquiry (Protected by requireAuth & CSRF verification)
app.post('/dashboard/delete/:id', requireAuth, async (req, res) => {
    try {
        const sessionToken = req.cookies?.admin_session;
        const providedCsrf = req.body?._csrf || req.headers['x-csrf-token'];

        // Validate Anti-CSRF Token
        if (!verifyCsrfToken(sessionToken, providedCsrf)) {
            console.warn(`[Security Alert] Rejected delete request due to invalid CSRF token from IP: ${req.ip}`);
            return res.status(403).send('Forbidden: Invalid or missing CSRF token.');
        }

        const { id } = req.params;

        // Validate MongoDB ObjectId to prevent malformed query exceptions
        if (!mongoose.Types.ObjectId.isValid(id)) {
            return res.status(400).send('Bad Request: Invalid inquiry ID format.');
        }

        const contact = await Contact.findById(id);

        if (contact && contact.attachment && contact.attachment.filename) {
            const filePath = path.join(UPLOADS_DIR, contact.attachment.filename);
            if (fs.existsSync(filePath)) {
                try { fs.unlinkSync(filePath); } catch { }
            }
        }

        await Contact.findByIdAndDelete(id);
        console.log(`[Dashboard] Deleted inquiry with ID: ${id}`);
        res.redirect('/dashboard?tab=inquiries&success=Inquiry+deleted+successfully');
    } catch (err) {
        console.error('[Delete Error]:', err);
        res.status(500).send('An error occurred while deleting the inquiry.');
    }
});

// ==============================================================================
// Dashboard Projects Management Endpoints (CRUD)
// ==============================================================================

// POST /dashboard/projects/create — Create New Project
app.post('/dashboard/projects/create', requireAuth, uploadProjectImage.single('projectImage'), async (req, res) => {
    try {
        const sessionToken = req.cookies?.admin_session;
        const providedCsrf = req.body?._csrf || req.headers['x-csrf-token'];
        if (!verifyCsrfToken(sessionToken, providedCsrf)) {
            if (req.file) { try { fs.unlinkSync(req.file.path); } catch { } }
            return res.status(403).send('Forbidden: Invalid or missing CSRF token.');
        }

        const rawTitle = req.body.title;
        const rawDesc = req.body.description;
        if (!rawTitle || !rawDesc) {
            if (req.file) { try { fs.unlinkSync(req.file.path); } catch { } }
            return res.redirect('/dashboard?tab=projects&error=Title+and+description+are+required');
        }

        const title = sanitizeText(rawTitle, 120);
        const description = sanitizeText(rawDesc, 1000, { allowNewlines: true });
        const year = sanitizeText(req.body.year || '2025', 20);
        const category = sanitizeText(req.body.category || 'Full Stack', 80);
        const link = sanitizeText(req.body.link || '#', 500);
        const github = sanitizeText(req.body.github || '', 500);
        const tags = (req.body.tags || '').split(',').map(t => sanitizeText(t.trim(), 40)).filter(Boolean);
        const featured = req.body.featured === 'on' || req.body.featured === 'true';
        const order = parseInt(req.body.order, 10) || 0;

        let image = '/uploads/projects/codeEditor.webp';
        if (req.file) {
            const ext = path.extname(req.file.filename).toLowerCase();
            const isValid = verifyFileSignature(req.file.path, ext);
            if (!isValid) {
                try { fs.unlinkSync(req.file.path); } catch { }
                return res.redirect('/dashboard?tab=projects&error=Security+error:+Invalid+image+signature');
            }
            image = `/uploads/projects/${req.file.filename}`;
        } else if (req.body.imageUrl) {
            image = sanitizeText(req.body.imageUrl, 500);
        }

        await Project.create({
            title,
            description,
            year,
            category,
            tags,
            link,
            github,
            image,
            featured,
            order
        });

        console.log(`[Dashboard] Created new portfolio project: "${title}" (featured: ${featured})`);
        res.redirect('/dashboard?tab=projects&success=Project+created+successfully');
    } catch (err) {
        console.error('[Create Project Error]:', err);
        if (req.file) { try { fs.unlinkSync(req.file.path); } catch { } }
        res.redirect('/dashboard?tab=projects&error=Failed+to+create+project');
    }
});

// POST /dashboard/projects/edit/:id — Update Existing Project
app.post('/dashboard/projects/edit/:id', requireAuth, uploadProjectImage.single('projectImage'), async (req, res) => {
    try {
        const sessionToken = req.cookies?.admin_session;
        const providedCsrf = req.body?._csrf || req.headers['x-csrf-token'];
        if (!verifyCsrfToken(sessionToken, providedCsrf)) {
            if (req.file) { try { fs.unlinkSync(req.file.path); } catch { } }
            return res.status(403).send('Forbidden: Invalid or missing CSRF token.');
        }

        const { id } = req.params;
        if (!mongoose.Types.ObjectId.isValid(id)) {
            if (req.file) { try { fs.unlinkSync(req.file.path); } catch { } }
            return res.redirect('/dashboard?tab=projects&error=Invalid+project+ID');
        }

        const project = await Project.findById(id);
        if (!project) {
            if (req.file) { try { fs.unlinkSync(req.file.path); } catch { } }
            return res.redirect('/dashboard?tab=projects&error=Project+not+found');
        }

        if (req.body.title) project.title = sanitizeText(req.body.title, 120);
        if (req.body.description) project.description = sanitizeText(req.body.description, 1000, { allowNewlines: true });
        if (req.body.year) project.year = sanitizeText(req.body.year, 20);
        if (req.body.category) project.category = sanitizeText(req.body.category, 80);
        if (req.body.link) project.link = sanitizeText(req.body.link, 500);
        if (req.body.github !== undefined) project.github = sanitizeText(req.body.github, 500);
        if (req.body.tags !== undefined) {
            project.tags = req.body.tags.split(',').map(t => sanitizeText(t.trim(), 40)).filter(Boolean);
        }
        project.featured = req.body.featured === 'on' || req.body.featured === 'true';
        if (req.body.order !== undefined) project.order = parseInt(req.body.order, 10) || 0;
        project.updatedAt = new Date();

        if (req.file) {
            const ext = path.extname(req.file.filename).toLowerCase();
            const isValid = verifyFileSignature(req.file.path, ext);
            if (!isValid) {
                try { fs.unlinkSync(req.file.path); } catch { }
                return res.redirect('/dashboard?tab=projects&error=Security+error:+Invalid+image+signature');
            }
            // Remove previous uploaded image if not default
            if (project.image && project.image.startsWith('/uploads/projects/proj_')) {
                const oldPath = path.join(PROJECTS_UPLOADS_DIR, path.basename(project.image));
                if (fs.existsSync(oldPath)) { try { fs.unlinkSync(oldPath); } catch { } }
            }
            project.image = `/uploads/projects/${req.file.filename}`;
        } else if (req.body.imageUrl) {
            project.image = sanitizeText(req.body.imageUrl, 500);
        }

        await project.save();
        console.log(`[Dashboard] Updated project ID ${id}: "${project.title}"`);
        res.redirect('/dashboard?tab=projects&success=Project+updated+successfully');
    } catch (err) {
        console.error('[Edit Project Error]:', err);
        if (req.file) { try { fs.unlinkSync(req.file.path); } catch { } }
        res.redirect('/dashboard?tab=projects&error=Failed+to+update+project');
    }
});

// POST /dashboard/projects/delete/:id — Delete Project
app.post('/dashboard/projects/delete/:id', requireAuth, async (req, res) => {
    try {
        const sessionToken = req.cookies?.admin_session;
        const providedCsrf = req.body?._csrf || req.headers['x-csrf-token'];
        if (!verifyCsrfToken(sessionToken, providedCsrf)) {
            return res.status(403).send('Forbidden: Invalid or missing CSRF token.');
        }

        const { id } = req.params;
        if (!mongoose.Types.ObjectId.isValid(id)) {
            return res.redirect('/dashboard?tab=projects&error=Invalid+project+ID');
        }

        const project = await Project.findById(id);
        if (project) {
            if (project.image && project.image.startsWith('/uploads/projects/proj_')) {
                const imgPath = path.join(PROJECTS_UPLOADS_DIR, path.basename(project.image));
                if (fs.existsSync(imgPath)) { try { fs.unlinkSync(imgPath); } catch { } }
            }
            await Project.findByIdAndDelete(id);
            console.log(`[Dashboard] Deleted project: ${id} ("${project.title}")`);
        }
        res.redirect('/dashboard?tab=projects&success=Project+deleted+successfully');
    } catch (err) {
        console.error('[Delete Project Error]:', err);
        res.redirect('/dashboard?tab=projects&error=Failed+to+delete+project');
    }
});

// ==============================================================================
// POST /dashboard/resume/upload — Upload & Replace Active Resume PDF
// Protected by requireAuth, CSRF token verification, and binary PDF signature inspection
// ==============================================================================
const RESUME_UPLOADS_DIR = path.join(UPLOADS_DIR, 'resume');
if (!fs.existsSync(RESUME_UPLOADS_DIR)) {
    fs.mkdirSync(RESUME_UPLOADS_DIR, { recursive: true });
}
const ACTIVE_RESUME_PATH = path.join(RESUME_UPLOADS_DIR, 'active-resume.pdf');

/**
 * Resolves the active resume PDF file path:
 * 1. Canonical uploaded copy (uploads/resume/active-resume.pdf)
 * 2. Most recently modified PDF in uploads/resume/
 * 3. Frontend docs directory fallback (Nitesh Kumar Vashisht Resume.pdf)
 */
function resolveActiveResumePath() {
    if (fs.existsSync(ACTIVE_RESUME_PATH)) {
        return ACTIVE_RESUME_PATH;
    }

    try {
        const pdfFiles = fs.readdirSync(RESUME_UPLOADS_DIR)
            .filter((name) => name.toLowerCase().endsWith('.pdf'))
            .map((name) => {
                const fullPath = path.join(RESUME_UPLOADS_DIR, name);
                return { fullPath, mtimeMs: fs.statSync(fullPath).mtimeMs };
            })
            .sort((a, b) => b.mtimeMs - a.mtimeMs);
        if (pdfFiles.length > 0) {
            return pdfFiles[0].fullPath;
        }
    } catch { }

    const docsBaseDir = process.env.DOCS_DIR || path.join(__dirname, '..', 'frontend-server', 'public', 'assets', 'docs');
    const docsPath = path.join(docsBaseDir, 'Nitesh Kumar Vashisht Resume.pdf');
    if (fs.existsSync(docsPath)) {
        return docsPath;
    }

    return null;
}

const resumeStorage = multer.diskStorage({
    destination: (req, file, cb) => {
        cb(null, RESUME_UPLOADS_DIR);
    },
    filename: (req, file, cb) => {
        const randomToken = crypto.randomBytes(6).toString('hex');
        cb(null, `resume_${Date.now()}_${randomToken}.pdf`);
    }
});

const uploadResume = multer({
    storage: resumeStorage,
    limits: { fileSize: 15 * 1024 * 1024 }, // 15MB limit
    fileFilter: (req, file, cb) => {
        const ext = path.extname(file.originalname).toLowerCase();
        if (ext !== '.pdf') {
            return cb(new Error('Only PDF documents (.pdf) are permitted.'));
        }
        cb(null, true);
    }
});

app.post('/dashboard/resume/upload', requireAuth, (req, res) => {
    uploadResume.single('resumeFile')(req, res, async function (err) {
        if (err) {
            return res.redirect(`/dashboard?tab=resume&error=${encodeURIComponent(err.message)}`);
        }

        const sessionToken = req.cookies?.admin_session;
        const providedCsrf = req.body?._csrf || req.headers['x-csrf-token'];
        if (!verifyCsrfToken(sessionToken, providedCsrf)) {
            if (req.file) { try { fs.unlinkSync(req.file.path); } catch { } }
            return res.status(403).redirect('/dashboard?tab=resume&error=Security+error:+Invalid+CSRF+token');
        }

        if (!req.file) {
            return res.redirect('/dashboard?tab=resume&error=No+resume+file+was+selected');
        }

        try {
            // Verify PDF Magic Bytes (%PDF- -> 0x25 0x50 0x44 0x46)
            const buffer = Buffer.alloc(4);
            const fd = fs.openSync(req.file.path, 'r');
            fs.readSync(fd, buffer, 0, 4, 0);
            fs.closeSync(fd);

            const isPdf = buffer[0] === 0x25 && buffer[1] === 0x50 && buffer[2] === 0x44 && buffer[3] === 0x46;
            if (!isPdf) {
                try { fs.unlinkSync(req.file.path); } catch { }
                return res.redirect('/dashboard?tab=resume&error=Security+error:+File+is+not+a+valid+PDF+document');
            }

            // Persist canonical active resume inside backend uploads
            fs.copyFileSync(req.file.path, ACTIVE_RESUME_PATH);

            // Also sync to local frontend static directories when present in monorepo
            try {
                const targetDir = process.env.DOCS_DIR || path.join(__dirname, '..', 'frontend-server', 'public', 'assets', 'docs');
                if (fs.existsSync(path.join(__dirname, '..', 'frontend-server', 'public')) || process.env.DOCS_DIR) {
                    if (!fs.existsSync(targetDir)) {
                        fs.mkdirSync(targetDir, { recursive: true });
                    }
                    fs.copyFileSync(req.file.path, path.join(targetDir, 'Nitesh Kumar Vashisht Resume.pdf'));
                }
                const frontendPublicRoot = path.join(__dirname, '..', 'frontend-server', 'public');
                if (fs.existsSync(frontendPublicRoot)) {
                    fs.copyFileSync(req.file.path, path.join(frontendPublicRoot, 'resume.pdf'));
                }
            } catch (syncErr) {
                console.warn('[Resume Sync Warning]:', syncErr.message);
            }

            console.log(`[Dashboard] Resume successfully updated: ${(req.file.size / 1024).toFixed(1)} KB`);
            res.redirect('/dashboard?tab=resume&success=Resume+successfully+updated');
        } catch (uploadErr) {
            console.error('[Resume Upload Error]:', uploadErr);
            if (req.file) { try { fs.unlinkSync(req.file.path); } catch { } }
            res.redirect('/dashboard?tab=resume&error=Failed+to+process+uploaded+resume');
        }
    });
});

// ==============================================================================
// Static Media Serving: Public Project Images & Secure Protected Uploads
// ==============================================================================

// Public Active Resume PDF Endpoint
app.get(['/resume.pdf', '/api/resume'], (req, res) => {
    const activePath = resolveActiveResumePath();
    if (!activePath || !fs.existsSync(activePath)) {
        return res.status(404).send('Resume PDF not found.');
    }

    res.setHeader('Content-Type', 'application/pdf');
    res.setHeader('Content-Disposition', 'inline; filename="Nitesh_Kumar_Vashisht_Resume.pdf"');
    res.setHeader('Cache-Control', 'no-cache, must-revalidate');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.sendFile(activePath);
});

// Public Project Images (Direct Access for Portfolio Showcase)
app.use('/uploads/projects', express.static(PROJECTS_UPLOADS_DIR, {
    dotfiles: 'deny',
    etag: true,
    lastModified: true,
    maxAge: 7 * 24 * 60 * 60 * 1000 // 7 days cache
}));

// GET /uploads/:filename — Secure Confidential Attachment Download (Protected by requireAuth)
app.get('/uploads/:filename', requireAuth, async (req, res) => {
    try {
        const rawFilename = path.basename(req.params.filename);
        const safePath = path.join(UPLOADS_DIR, rawFilename);

        if (!fs.existsSync(safePath)) {
            return res.status(404).send('File not found');
        }

        const contact = await Contact.findOne({ 'attachment.filename': rawFilename });
        const downloadName = contact?.attachment?.originalName || rawFilename;
        const sanitizedDownloadName = downloadName.replace(/[^a-zA-Z0-9._-]/g, '_');

        // Security headers: Force download, disable browser script execution
        res.setHeader('Content-Type', 'application/octet-stream');
        res.setHeader('Content-Disposition', `attachment; filename="${sanitizedDownloadName}"`);
        res.setHeader('X-Content-Type-Options', 'nosniff');
        res.setHeader('Content-Security-Policy', "default-src 'none'; sandbox");
        res.setHeader('X-Frame-Options', 'DENY');

        const stream = fs.createReadStream(safePath);
        stream.pipe(res);
    } catch (err) {
        console.error('[File Download Error]:', err);
        res.status(500).send('An error occurred while accessing the requested file.');
    }
});

// ==============================================================================
// Public API Routes (Rate-Limited)
// ==============================================================================

// Health Check
app.get('/api/health', (req, res) => {
    res.json({
        status: 'ok',
        uptime: Math.round(process.uptime()),
        mongoConnected: mongoose.connection.readyState === 1
    });
});

// GET /api/projects — Public Dynamic Projects API (Rate-Limited)
app.get('/api/projects', apiLimiter, async (req, res) => {
    try {
        const filter = {};
        if (req.query.featured === 'true') {
            filter.featured = true;
        }
        const projects = await Project.find(filter).sort({ order: 1, createdAt: -1 });
        res.json({
            success: true,
            count: projects.length,
            data: projects
        });
    } catch (err) {
        console.error('[API Projects Error]:', err);
        res.status(500).json({ success: false, message: 'Failed to retrieve projects.' });
    }
});

// GET /api/projects/:id — Single Project Details (Rate-Limited)
app.get('/api/projects/:id', apiLimiter, async (req, res) => {
    try {
        const { id } = req.params;
        if (!mongoose.Types.ObjectId.isValid(id)) {
            return res.status(400).json({ success: false, message: 'Invalid project ID format.' });
        }
        const project = await Project.findById(id);
        if (!project) {
            return res.status(404).json({ success: false, message: 'Project not found.' });
        }
        res.json({ success: true, data: project });
    } catch (err) {
        res.status(500).json({ success: false, message: 'Failed to retrieve project details.' });
    }
});

// POST /api/connect (Primary requested endpoint)
app.post('/api/connect', connectLimiter, handleUpload, handleContactSubmission);

// POST /api/contact (Backward-compatible alias)
app.post('/api/contact', connectLimiter, handleUpload, handleContactSubmission);

// ==============================================================================
// Terminal Global Error Handling Middleware (Defends against information leakage)
// ==============================================================================
app.use((err, req, res, next) => {
    const isCorsError = err.message && err.message.includes('CORS policy');
    const statusCode = err.status || (isCorsError ? 403 : 500);

    if (process.env.NODE_ENV !== 'production') {
        console.error('[Unhandled Request Error]:', err);
    } else {
        console.error(`[Server Error ${statusCode}]:`, err.message);
    }

    if (req.xhr || req.headers.accept?.includes('application/json') || req.path.startsWith('/api/')) {
        return res.status(statusCode).json({
            success: false,
            message: process.env.NODE_ENV === 'production' && !isCorsError
                ? 'An internal server error occurred.'
                : err.message
        });
    }

    res.status(statusCode).send(
        process.env.NODE_ENV === 'production' && !isCorsError
            ? '500 — An internal server error occurred.'
            : `Server Error: ${err.message}`
    );
});

// ==============================================================================
// Start Server (Dual-Stack IPv4 / IPv6 Listener for Container & Cloud Environments)
// ==============================================================================
function startDualStackServer(appInstance, port) {
    let server;
    try {
        server = appInstance.listen(port, '::', () => {
            console.log(`[Server] Portfolio backend running at: http://localhost:${port} (Dual-Stack IPv4/IPv6)`);
            console.log(`[Server] POST endpoint:  http://localhost:${port}/api/connect`);
            console.log(`[Server] Admin dashboard: http://localhost:${port}/dashboard`);
            console.log(`[Server] Admin login:     http://localhost:${port}/login`);
        });
        server.on('error', (err) => {
            if (err.code === 'EAFNOSUPPORT' || err.code === 'EADDRNOTAVAIL') {
                console.log(`[Server] IPv6 unsupported, falling back to 0.0.0.0:${port}`);
                appInstance.listen(port, '0.0.0.0');
            } else {
                console.error(`[Server Network Error on port ${port}]:`, err.message);
            }
        });
    } catch {
        server = appInstance.listen(port, '0.0.0.0');
    }
    return server;
}

startDualStackServer(app, PORT);
