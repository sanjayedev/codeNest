const mongoose = require('mongoose');
const dotenv = require('dotenv');
const jwt = require('jsonwebtoken');
const { Server } = require('socket.io');
const logger = require('./utils/logger');

dotenv.config();

// Fail loudly rather than silently signing tokens with a guessable key.
if (!process.env.JWT_SECRET) {
    logger.error('startup_failed', { reason: 'JWT_SECRET is not set. Copy .env.example to .env and fill it in.' });
    process.exit(1);
}

const app = require('./app');
const PORT = process.env.PORT || 5000;
const allowedOrigins = app.locals.allowedOrigins || ['http://localhost:5173'];

// Listen first: repository analysis does not need a database, so the API stays
// useful even when MongoDB is unreachable. Only the account and saved-project
// features depend on the connection below.
const server = app.listen(PORT, () => {
    logger.info('server_started', { port: Number(PORT), allowedOrigins });
});

const sanitizeRoom = (raw) => {
    const clean = String(raw || '').trim().replace(/[^A-Za-z0-9._-]/g, '');
    return clean ? `project:${clean.slice(0, 64)}` : null;
};

const io = new Server(server, {
    cors: {
        origin(origin, callback) {
            if (!origin || allowedOrigins.includes(origin)) return callback(null, true);
            return callback(new Error('Origin not allowed by CORS'), false);
        },
        methods: ['GET', 'POST'],
        credentials: true
    }
});

// Authenticate sockets via JWT when provided; reject forged tokens immediately.
io.use((socket, next) => {
    const token = socket.handshake.auth?.token;
    if (!token) {
        if (process.env.SOCKET_REQUIRE_AUTH === 'true') {
            return next(new Error('Authentication required'));
        }
        return next();
    }
    try {
        socket.data.user = jwt.verify(token, process.env.JWT_SECRET, { algorithms: ['HS256'] });
        return next();
    } catch {
        return next(new Error('Invalid authentication token'));
    }
});

io.on('connection', (socket) => {
    let activeRoom = null;

    socket.on('join-room', (data) => {
        const room = sanitizeRoom(data?.projectId);
        if (!room) return;
        if (activeRoom) socket.leave(activeRoom);
        activeRoom = room;
        socket.join(room);
        io.to(room).emit('presence-update', {
            event: 'join',
            userId: socket.data.user?.id || null,
            user: data?.user?.name ? { name: String(data.user.name).slice(0, 60) } : null
        });
    });

    socket.on('active-file', (data) => {
        if (!activeRoom || typeof data?.activeFile !== 'string') return;
        io.to(activeRoom).emit('file-presence', {
            userId: socket.data.user?.id || null,
            activeFile: data.activeFile.slice(0, 200)
        });
    });

    socket.on('code-change', (data) => {
        if (!activeRoom || typeof data?.path !== 'string' || typeof data?.content !== 'string') return;
        if (data.content.length > 200_000) return;
        socket.broadcast.to(activeRoom).emit('code-sync', {
            path: data.path.slice(0, 200),
            content: data.content,
            fromUserId: socket.data.user?.id || null
        });
    });
});

mongoose.connect(process.env.MONGO_URI || 'mongodb://localhost:27017/codenest', {
    serverSelectionTimeoutMS: 3000
})
    .then(() => logger.info('mongodb_connected'))
    .catch((err) => logger.warn('mongodb_unavailable', {
        reason: err.message,
        note: 'Authentication and saved projects are disabled until MongoDB is reachable.'
    }));

mongoose.connection.on('disconnected', () => logger.warn('mongodb_disconnected'));

const shutdown = (signal) => {
    logger.info('shutdown_initiated', { signal });
    io.close();
    server.close(async () => {
        await mongoose.connection.close().catch(() => { });
        process.exit(0);
    });
    // Do not hang forever if a connection refuses to drain.
    setTimeout(() => process.exit(1), 10000).unref();
};

process.on('SIGINT', () => shutdown('SIGINT'));
process.on('SIGTERM', () => shutdown('SIGTERM'));
