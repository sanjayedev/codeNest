const LEVELS = { debug: 10, info: 20, warn: 30, error: 40, silent: 100 };
const REDACT_KEYS = /password|secret|token|authorization|cookie|jwt|api[_-]?key|mongo[_-]?uri/i;

function getThreshold() {
    if (process.env.LOG_LEVEL && LEVELS[process.env.LOG_LEVEL] !== undefined) {
        return LEVELS[process.env.LOG_LEVEL];
    }
    return process.env.NODE_ENV === 'test' ? LEVELS.silent : LEVELS.info;
}

function redact(value, depth = 0) {
    if (depth > 4 || value === null || typeof value !== 'object') return value;
    if (value instanceof Error) {
        return {
            name: value.name,
            message: value.message,
            code: value.code,
            ...(process.env.NODE_ENV !== 'production' ? { stack: value.stack } : {})
        };
    }
    if (Array.isArray(value)) return value.slice(0, 20).map((item) => redact(item, depth + 1));
    const clean = {};
    for (const [key, val] of Object.entries(value)) {
        clean[key] = REDACT_KEYS.test(key) ? '[REDACTED]' : redact(val, depth + 1);
    }
    return clean;
}

function emit(level, message, meta = {}) {
    if (LEVELS[level] < getThreshold()) return;
    const entry = {
        ts: new Date().toISOString(),
        level,
        msg: message,
        ...redact(meta)
    };
    const line = JSON.stringify(entry);
    if (level === 'error' || level === 'warn') {
        console.error(line);
    } else {
        console.log(line);
    }
}

module.exports = {
    debug: (msg, meta) => emit('debug', msg, meta),
    info: (msg, meta) => emit('info', msg, meta),
    warn: (msg, meta) => emit('warn', msg, meta),
    error: (msg, meta) => emit('error', msg, meta),
    redact
};
