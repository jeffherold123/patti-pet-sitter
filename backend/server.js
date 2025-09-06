/*
 * Patti backend server
 *
 * This file implements a very small REST-like API for the Patti pet sitting
 * platform using only the built-in Node.js libraries. It handles user
 * registration, login, profile management, listing search, booking and
 * reviews. Data is persisted in a JSON file on disk and loaded at
 * startup. Authentication is done via simple signed tokens using HMAC.
 */

const http = require('http');
const fs = require('fs').promises;
const path = require('path');
const crypto = require('crypto');

// Location of the JSON database file relative to this script.
const DATA_FILE = path.join(__dirname, 'data.json');
// Secret key for signing tokens. In production this should come from an
// environment variable and be kept private.
const SECRET_KEY = 'replace-with-a-secure-secret-key';
// Token validity period in milliseconds (7 days).
const TOKEN_TTL = 7 * 24 * 60 * 60 * 1000;

// In-memory database representation. Populated on startup.
let db = { users: [], listings: [], bookings: [], reviews: [] };

/**
 * Load data from disk into memory. If the data file does not exist it
 * will be created with empty collections.
 */
async function loadData() {
  try {
    const content = await fs.readFile(DATA_FILE, 'utf8');
    db = JSON.parse(content);
  } catch (err) {
    // If the file cannot be read (e.g., it doesn't exist) initialise
    // the database with empty collections and persist it to disk.
    await saveData();
  }
}

/**
 * Persist the in-memory database to disk. All writes to the database
 * should go through this function to maintain consistency.
 */
async function saveData() {
  await fs.writeFile(DATA_FILE, JSON.stringify(db, null, 2));
}

/**
 * Generate a cryptographically random identifier using the Web Crypto API
 * available in Node.js. This function wraps crypto.randomUUID if
 * available (Node.js 16+) or falls back to random bytes.
 */
function generateId() {
  if (typeof crypto.randomUUID === 'function') {
    return crypto.randomUUID();
  }
  return crypto.randomBytes(16).toString('hex');
}

/**
 * Create a signed token for the given user ID. The token contains the
 * user ID and an expiry timestamp. The payload is base64 encoded
 * alongside an HMAC signature. The resulting string looks like
 * `${payloadBase64}.${signature}` similar to a JSON Web Token but
 * considerably simpler.
 */
function createToken(userId) {
  const expires = Date.now() + TOKEN_TTL;
  const payload = JSON.stringify({ id: userId, exp: expires });
  const payloadBase64 = Buffer.from(payload).toString('base64url');
  const signature = crypto
    .createHmac('sha256', SECRET_KEY)
    .update(payloadBase64)
    .digest('base64url');
  return `${payloadBase64}.${signature}`;
}

/**
 * Verify the validity of a token. On success returns the user ID,
 * otherwise returns null. The token is invalid if the signature
 * does not match or if it has expired.
 */
function verifyToken(token) {
  if (!token) return null;
  const parts = token.split('.');
  if (parts.length !== 2) return null;
  const [payloadBase64, signature] = parts;
  const expectedSig = crypto
    .createHmac('sha256', SECRET_KEY)
    .update(payloadBase64)
    .digest('base64url');
  if (!crypto.timingSafeEqual(Buffer.from(signature), Buffer.from(expectedSig))) {
    return null;
  }
  try {
    const payloadStr = Buffer.from(payloadBase64, 'base64url').toString('utf8');
    const payload = JSON.parse(payloadStr);
    if (Date.now() > payload.exp) return null;
    return payload.id;
  } catch {
    return null;
  }
}

/**
 * Hash a plaintext password using SHA-256 with a random salt. This is
 * not as strong as bcrypt but suffices for demonstration purposes and
 * avoids requiring external dependencies. Returns the salt and hash
 * concatenated by a colon.
 */
function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const hash = crypto
    .createHash('sha256')
    .update(salt + password)
    .digest('hex');
  return `${salt}:${hash}`;
}

/**
 * Verify a plaintext password against a stored salt:hash string. Returns
 * true if they match.
 */
function verifyPassword(stored, password) {
  const [salt, hash] = stored.split(':');
  const computed = crypto
    .createHash('sha256')
    .update(salt + password)
    .digest('hex');
  return crypto.timingSafeEqual(Buffer.from(hash), Buffer.from(computed));
}

/**
 * Helper to collect the body of a request as text. Returns a promise
 * resolving with the body string.
 */
async function collectRequestBody(req) {
  return new Promise((resolve, reject) => {
    let body = '';
    req.on('data', chunk => {
      body += chunk;
      // Protect against large bodies
      if (body.length > 1e6) {
        req.connection.destroy();
        reject(new Error('Body too large'));
      }
    });
    req.on('end', () => resolve(body));
    req.on('error', err => reject(err));
  });
}

/**
 * Send a JSON response with the appropriate headers. Takes care of
 * stringifying the object and setting status codes.
 */
function sendJson(res, status, obj) {
  const json = JSON.stringify(obj);
  res.statusCode = status;
  res.setHeader('Content-Type', 'application/json');
  res.end(json);
}

/**
 * Send a plain text response. Useful for CORS preflight.
 */
function sendPlain(res, status, text) {
  res.statusCode = status;
  res.setHeader('Content-Type', 'text/plain');
  res.end(text);
}

/**
 * Simple routing function. Given a request and response, this function
 * dispatches to the appropriate handler based on the method and
 * pathname. Unknown routes return 404.
 */
async function handleRequest(req, res) {
  // Apply CORS headers for all requests
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization');
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
  // Respond to preflight requests immediately
  if (req.method === 'OPTIONS') {
    sendPlain(res, 200, '');
    return;
  }
  // Parse URL and query parameters
  const parsedUrl = new URL(req.url, `http://${req.headers.host}`);
  const pathname = parsedUrl.pathname;
  const query = Object.fromEntries(parsedUrl.searchParams.entries());
  try {
    if (req.method === 'POST' && pathname === '/api/register') {
      const body = JSON.parse(await collectRequestBody(req) || '{}');
      const { username, email, password } = body;
      if (!username || !email || !password) {
        sendJson(res, 400, { error: 'Missing username, email or password' });
        return;
      }
      const exists = db.users.find(u => u.username === username || u.email === email);
      if (exists) {
        sendJson(res, 400, { error: 'Username or email already in use' });
        return;
      }
      const id = generateId();
      const hashed = hashPassword(password);
      const user = {
        id,
        username,
        email,
        password: hashed,
        credits: 1,
        profile: {},
        createdAt: new Date().toISOString(),
        hostRating: { total: 0, count: 0 },
        petRating: { total: 0, count: 0 },
      };
      db.users.push(user);
      await saveData();
      sendJson(res, 200, { message: 'User registered successfully' });
      return;
    }
    if (req.method === 'POST' && pathname === '/api/login') {
      const body = JSON.parse(await collectRequestBody(req) || '{}');
      const { username, email, password } = body;
      if (!password || (!username && !email)) {
        sendJson(res, 400, { error: 'Missing credentials' });
        return;
      }
      const user = db.users.find(u => (username && u.username === username) || (email && u.email === email));
      if (!user || !verifyPassword(user.password, password)) {
        sendJson(res, 400, { error: 'Invalid username/email or password' });
        return;
      }
      const token = createToken(user.id);
      sendJson(res, 200, { token });
      return;
    }
    if (req.method === 'GET' && pathname === '/api/me') {
      const auth = req.headers['authorization'] || '';
      const token = auth.startsWith('Bearer ') ? auth.slice(7) : null;
      const userId = verifyToken(token);
      if (!userId) {
        sendJson(res, 401, { error: 'Unauthorized' });
        return;
      }
      const user = db.users.find(u => u.id === userId);
      if (!user) {
        sendJson(res, 403, { error: 'User not found' });
        return;
      }
      const hostAvg = user.hostRating.count ? user.hostRating.total / user.hostRating.count : null;
      const petAvg = user.petRating.count ? user.petRating.total / user.petRating.count : null;
      sendJson(res, 200, {
        id: user.id,
        username: user.username,
        email: user.email,
        credits: user.credits,
        profile: user.profile,
        hostRating: hostAvg,
        petRating: petAvg,
      });
      return;
    }
    if (req.method === 'POST' && pathname === '/api/profile') {
      const auth = req.headers['authorization'] || '';
      const token = auth.startsWith('Bearer ') ? auth.slice(7) : null;
      const userId = verifyToken(token);
      if (!userId) {
        sendJson(res, 401, { error: 'Unauthorized' });
        return;
      }
      const user = db.users.find(u => u.id === userId);
      if (!user) {
        sendJson(res, 403, { error: 'User not found' });
        return;
      }
      const body = JSON.parse(await collectRequestBody(req) || '{}');
      const { name, bio, location, houseDescription, petName, petType, petDescription } = body;
      if (!name || !location) {
        sendJson(res, 400, { error: 'Name and location are required' });
        return;
      }
      user.profile = {
        name,
        bio: bio || '',
        location,
        houseDescription: houseDescription || '',
        pet: {
          name: petName || '',
          type: petType || '',
          description: petDescription || '',
        },
      };
      // Create or update listing
      const listing = {
        id: user.id,
        userId: user.id,
        name,
        bio: bio || '',
        location,
        houseDescription: houseDescription || '',
        pet: {
          name: petName || '',
          type: petType || '',
          description: petDescription || '',
        },
        createdAt: new Date().toISOString(),
      };
      const idx = db.listings.findIndex(l => l.id === user.id);
      if (idx >= 0) {
        db.listings[idx] = listing;
      } else {
        db.listings.push(listing);
      }
      await saveData();
      sendJson(res, 200, { message: 'Profile updated' });
      return;
    }
    if (req.method === 'GET' && pathname === '/api/listings') {
      let results = db.listings.map(l => ({ ...l }));
      if (query.location) {
        const loc = query.location.toLowerCase();
        results = results.filter(l => l.location && l.location.toLowerCase().includes(loc));
      }
      if (query.petType) {
        const pt = query.petType.toLowerCase();
        results = results.filter(l => l.pet && l.pet.type && l.pet.type.toLowerCase().includes(pt));
      }
      if (query.search) {
        const s = query.search.toLowerCase();
        results = results.filter(l => (l.name && l.name.toLowerCase().includes(s)) || (l.bio && l.bio.toLowerCase().includes(s)));
      }
      // Add rating information
      results = results.map(l => {
        const host = db.users.find(u => u.id === l.userId);
        const hostAvg = host.hostRating.count ? host.hostRating.total / host.hostRating.count : null;
        const petAvg = host.petRating.count ? host.petRating.total / host.petRating.count : null;
        return { ...l, hostRating: hostAvg, petRating: petAvg, credits: host.credits };
      });
      sendJson(res, 200, results);
      return;
    }
    if (req.method === 'GET' && pathname.startsWith('/api/listings/')) {
      const id = pathname.split('/')[3];
      const listing = db.listings.find(l => l.id === id);
      if (!listing) {
        sendJson(res, 404, { error: 'Listing not found' });
        return;
      }
      const host = db.users.find(u => u.id === listing.userId);
      const hostAvg = host.hostRating.count ? host.hostRating.total / host.hostRating.count : null;
      const petAvg = host.petRating.count ? host.petRating.total / host.petRating.count : null;
      sendJson(res, 200, { ...listing, hostRating: hostAvg, petRating: petAvg, credits: host.credits });
      return;
    }
    if (req.method === 'POST' && pathname === '/api/book') {
      const auth = req.headers['authorization'] || '';
      const token = auth.startsWith('Bearer ') ? auth.slice(7) : null;
      const userId = verifyToken(token);
      if (!userId) {
        sendJson(res, 401, { error: 'Unauthorized' });
        return;
      }
      const user = db.users.find(u => u.id === userId);
      const body = JSON.parse(await collectRequestBody(req) || '{}');
      const { listingId, startDate, endDate } = body;
      if (!listingId) {
        sendJson(res, 400, { error: 'Missing listingId' });
        return;
      }
      const listing = db.listings.find(l => l.id === listingId);
      if (!listing) {
        sendJson(res, 404, { error: 'Listing not found' });
        return;
      }
      if (listing.userId === user.id) {
        sendJson(res, 400, { error: 'You cannot book your own listing' });
        return;
      }
      if (user.credits < 1) {
        sendJson(res, 400, { error: 'Insufficient credits to book' });
        return;
      }
      // Transfer credit
      user.credits -= 1;
      const host = db.users.find(u => u.id === listing.userId);
      host.credits += 1;
      const booking = {
        id: generateId(),
        listingId: listing.id,
        hostId: listing.userId,
        ownerId: user.id,
        startDate: startDate || null,
        endDate: endDate || null,
        createdAt: new Date().toISOString(),
        status: 'confirmed',
        feePaid: false,
        reviewed: false,
      };
      db.bookings.push(booking);
      await saveData();
      sendJson(res, 200, { message: 'Booking confirmed', booking });
      return;
    }
    if (req.method === 'GET' && pathname === '/api/my-bookings') {
      const auth = req.headers['authorization'] || '';
      const token = auth.startsWith('Bearer ') ? auth.slice(7) : null;
      const userId = verifyToken(token);
      if (!userId) {
        sendJson(res, 401, { error: 'Unauthorized' });
        return;
      }
      const bookings = db.bookings.filter(b => b.ownerId === userId || b.hostId === userId);
      const enriched = bookings.map(b => {
        const listing = db.listings.find(l => l.id === b.listingId);
        const host = db.users.find(u => u.id === b.hostId);
        const owner = db.users.find(u => u.id === b.ownerId);
        return {
          ...b,
          listing,
          host: { id: host.id, username: host.username, profile: host.profile },
          owner: { id: owner.id, username: owner.username, profile: owner.profile },
        };
      });
      sendJson(res, 200, enriched);
      return;
    }
    if (req.method === 'POST' && pathname === '/api/review') {
      const auth = req.headers['authorization'] || '';
      const token = auth.startsWith('Bearer ') ? auth.slice(7) : null;
      const userId = verifyToken(token);
      if (!userId) {
        sendJson(res, 401, { error: 'Unauthorized' });
        return;
      }
      const user = db.users.find(u => u.id === userId);
      const body = JSON.parse(await collectRequestBody(req) || '{}');
      const { bookingId, rating, comment } = body;
      if (!bookingId || rating === undefined) {
        sendJson(res, 400, { error: 'Missing bookingId or rating' });
        return;
      }
      const booking = db.bookings.find(b => b.id === bookingId);
      if (!booking) {
        sendJson(res, 404, { error: 'Booking not found' });
        return;
      }
      if (booking.ownerId !== user.id) {
        sendJson(res, 403, { error: 'Only the booking owner can leave a review' });
        return;
      }
      if (booking.reviewed) {
        sendJson(res, 400, { error: 'Booking already reviewed' });
        return;
      }
      const numericRating = parseFloat(rating);
      if (isNaN(numericRating) || numericRating < 1 || numericRating > 5) {
        sendJson(res, 400, { error: 'Rating must be a number between 1 and 5' });
        return;
      }
      const review = {
        id: generateId(),
        bookingId,
        hostId: booking.hostId,
        ownerId: booking.ownerId,
        rating: numericRating,
        comment: comment || '',
        createdAt: new Date().toISOString(),
      };
      db.reviews.push(review);
      booking.reviewed = true;
      // Update host rating
      const host = db.users.find(u => u.id === booking.hostId);
      host.hostRating.total += numericRating;
      host.hostRating.count += 1;
      // Update pet rating for owner
      const owner = db.users.find(u => u.id === booking.ownerId);
      owner.petRating.total += numericRating;
      owner.petRating.count += 1;
      await saveData();
      sendJson(res, 200, { message: 'Review submitted' });
      return;
    }
    // If no route matched return 404
    sendJson(res, 404, { error: 'Not found' });
  } catch (err) {
    console.error('Internal server error:', err);
    sendJson(res, 500, { error: 'Internal server error' });
  }
}

/**
 * Entry point: load data from disk then start the HTTP server. We
 * listen on port 3001 to leave 3000 free for the front-end development
 * server. Any errors during startup will be logged and the process
 * will exit.
 */
async function startServer() {
  await loadData();
  const server = http.createServer(handleRequest);
  const port = process.env.PORT || 3001;
  server.listen(port, () => {
    console.log(`Patti backend listening on port ${port}`);
  });
}

startServer().catch(err => {
  console.error('Failed to start server:', err);
});