// Utility functions shared across all pages

const API_BASE = 'http://localhost:3001/api';

// Determine if we are running from the file system (i.e. not through
// a web server). When loaded via file:// the browser extension in
// this environment blocks fetch requests to localhost, so we fall back
// to a local implementation that stores data in localStorage. When
// running in a proper deployment the API_BASE will be reachable and
// these local helpers will be unused.
const useLocal = window.location.protocol === 'file:';

if (useLocal) {
  initializeLocalDB();
}

/**
 * Send an HTTP request to the backend API. By default the token
 * stored in localStorage under the key 'token' will be sent in the
 * Authorization header. Set auth=false to omit the token.
 *
 * @param {string} method - HTTP method (GET, POST, etc.)
 * @param {string} endpoint - API endpoint beginning with '/'
 * @param {Object|null} data - Body to send for POST requests
 * @param {boolean} auth - Whether to include the Authorization header
 */
async function apiRequest(method, endpoint, data = null, auth = true) {
  // If running locally (file://) we handle API calls through a
  // JavaScript implementation backed by localStorage. Otherwise we
  // perform a network fetch to the backend server.
  if (useLocal) {
    return localApiRequest(method, endpoint, data, auth);
  }
  const options = {
    method,
    headers: {
      'Content-Type': 'application/json',
    },
  };
  if (auth) {
    const token = localStorage.getItem('token');
    if (token) {
      options.headers['Authorization'] = 'Bearer ' + token;
    }
  }
  if (data) {
    options.body = JSON.stringify(data);
  }
  const response = await fetch(API_BASE + endpoint, options);
  const text = await response.text();
  try {
    return JSON.parse(text);
  } catch {
    return { error: 'Invalid response from server' };
  }
}

/**
 * Display a message to the user in a dedicated container. The element
 * should exist on the page. Types can be 'error' or 'success'.
 *
 * @param {string} id - DOM element ID where the message appears
 * @param {string} text - Message text
 * @param {string} type - 'error' or 'success'
 */
function setMessage(id, text, type) {
  const container = document.getElementById(id);
  if (!container) return;
  container.innerHTML = '';
  if (!text) return;
  const div = document.createElement('div');
  div.className = type === 'error' ? 'error' : 'success';
  div.textContent = text;
  container.appendChild(div);
}

/**
 * Ensure that the user is authenticated. If a token is not present in
 * localStorage the user will be redirected to the login page.
 */
function requireAuth() {
  const token = localStorage.getItem('token');
  if (!token) {
    window.location.href = 'login.html';
  }
}

/**
 * Log out the current user by removing the token and redirecting to
 * the login page.
 */
function logout() {
  localStorage.removeItem('token');
  window.location.href = 'login.html';
}

// -----------------------------------------------------------------------------
// Local API implementation for offline usage
//
// When the site is opened via the file:// protocol we cannot perform
// network requests to localhost. These helper functions emulate the
// backend API by storing data in localStorage. The data schema and
// behaviour mirror the Node.js backend for consistency.

/**
 * Ensure that localStorage has a database and sessions store. The
 * structure mirrors the server side: users, listings, bookings,
 * reviews. Sessions map tokens to user IDs.
 */
function initializeLocalDB() {
  if (!localStorage.getItem('pattiDB')) {
    const db = {
      users: [],
      listings: [],
      bookings: [],
      reviews: [],
    };
    localStorage.setItem('pattiDB', JSON.stringify(db));
  }
  if (!localStorage.getItem('pattiSessions')) {
    localStorage.setItem('pattiSessions', JSON.stringify({}));
  }
}

function getLocalDB() {
  return JSON.parse(localStorage.getItem('pattiDB'));
}

function saveLocalDB(db) {
  localStorage.setItem('pattiDB', JSON.stringify(db));
}

function getLocalSessions() {
  return JSON.parse(localStorage.getItem('pattiSessions'));
}

function saveLocalSessions(sessions) {
  localStorage.setItem('pattiSessions', JSON.stringify(sessions));
}

function localGenerateId() {
  return Date.now().toString(36) + Math.random().toString(36).substr(2, 6);
}

async function localApiRequest(method, endpoint, data = null, auth = true) {
  const db = getLocalDB();
  const sessions = getLocalSessions();
  // Extract token from stored location instead of headers
  let token = null;
  if (auth) {
    token = localStorage.getItem('token');
  }
  // Helper to require authentication
  function requireUser() {
    if (!token || !sessions[token]) {
      return null;
    }
    const userId = sessions[token];
    return db.users.find(u => u.id === userId) || null;
  }
  // Routing logic
  try {
    // Remove query parameters for simplicity
    const [pathPart, queryString] = endpoint.split('?');
    const path = pathPart;
    // Parse query into an object
    const query = {};
    if (queryString) {
      queryString.split('&').forEach(kv => {
        const [key, value] = kv.split('=');
        query[decodeURIComponent(key)] = decodeURIComponent(value);
      });
    }
    // Registration
    if (method === 'POST' && path === '/register') {
      const { username, email, password } = data || {};
      if (!username || !email || !password) {
        return { error: 'Missing username, email or password' };
      }
      if (db.users.some(u => u.username === username || u.email === email)) {
        return { error: 'Username or email already in use' };
      }
      const id = localGenerateId();
      const user = {
        id,
        username,
        email,
        password, // Note: plain text for local storage
        credits: 1,
        profile: {},
        createdAt: new Date().toISOString(),
        hostRating: { total: 0, count: 0 },
        petRating: { total: 0, count: 0 },
      };
      db.users.push(user);
      saveLocalDB(db);
      return { message: 'User registered successfully' };
    }
    // Login
    if (method === 'POST' && path === '/login') {
      const { username, email, password } = data || {};
      let user;
      if (username) {
        user = db.users.find(u => u.username === username);
      } else if (email) {
        user = db.users.find(u => u.email === email);
      }
      if (!user || user.password !== password) {
        return { error: 'Invalid username/email or password' };
      }
      // Create token and associate with user
      const newToken = localGenerateId();
      sessions[newToken] = user.id;
      saveLocalSessions(sessions);
      return { token: newToken };
    }
    // Get current user
    if (method === 'GET' && path === '/me') {
      const user = requireUser();
      if (!user) {
        return { error: 'Unauthorized' };
      }
      const hostAvg = user.hostRating.count ? user.hostRating.total / user.hostRating.count : null;
      const petAvg = user.petRating.count ? user.petRating.total / user.petRating.count : null;
      return {
        id: user.id,
        username: user.username,
        email: user.email,
        credits: user.credits,
        profile: user.profile,
        hostRating: hostAvg,
        petRating: petAvg,
      };
    }
    // Update profile
    if (method === 'POST' && path === '/profile') {
      const user = requireUser();
      if (!user) {
        return { error: 'Unauthorized' };
      }
      const { name, bio, location, houseDescription, petName, petType, petDescription } = data || {};
      if (!name || !location) {
        return { error: 'Name and location are required' };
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
      const listingIndex = db.listings.findIndex(l => l.id === user.id);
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
      if (listingIndex >= 0) {
        db.listings[listingIndex] = listing;
      } else {
        db.listings.push(listing);
      }
      saveLocalDB(db);
      return { message: 'Profile updated' };
    }
    // Get listings
    if (method === 'GET' && path === '/listings') {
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
      results = results.map(l => {
        const host = db.users.find(u => u.id === l.userId);
        const hostAvg = host.hostRating.count ? host.hostRating.total / host.hostRating.count : null;
        const petAvg = host.petRating.count ? host.petRating.total / host.petRating.count : null;
        return { ...l, hostRating: hostAvg, petRating: petAvg, credits: host.credits };
      });
      return results;
    }
    // Get listing by ID
    if (method === 'GET' && path.startsWith('/listings/')) {
      const id = path.split('/')[2];
      const listing = db.listings.find(l => l.id === id);
      if (!listing) {
        return { error: 'Listing not found' };
      }
      const host = db.users.find(u => u.id === listing.userId);
      const hostAvg = host.hostRating.count ? host.hostRating.total / host.hostRating.count : null;
      const petAvg = host.petRating.count ? host.petRating.total / host.petRating.count : null;
      return { ...listing, hostRating: hostAvg, petRating: petAvg, credits: host.credits };
    }
    // Create booking
    if (method === 'POST' && path === '/book') {
      const user = requireUser();
      if (!user) {
        return { error: 'Unauthorized' };
      }
      const { listingId, startDate, endDate } = data || {};
      if (!listingId) {
        return { error: 'Missing listingId' };
      }
      const listing = db.listings.find(l => l.id === listingId);
      if (!listing) {
        return { error: 'Listing not found' };
      }
      if (listing.userId === user.id) {
        return { error: 'You cannot book your own listing' };
      }
      if (user.credits < 1) {
        return { error: 'Insufficient credits to book' };
      }
      user.credits -= 1;
      const host = db.users.find(u => u.id === listing.userId);
      host.credits += 1;
      const booking = {
        id: localGenerateId(),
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
      saveLocalDB(db);
      return { message: 'Booking confirmed', booking };
    }
    // Get my bookings
    if (method === 'GET' && path === '/my-bookings') {
      const user = requireUser();
      if (!user) {
        return { error: 'Unauthorized' };
      }
      const bookings = db.bookings.filter(b => b.ownerId === user.id || b.hostId === user.id);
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
      return enriched;
    }
    // Review booking
    if (method === 'POST' && path === '/review') {
      const user = requireUser();
      if (!user) {
        return { error: 'Unauthorized' };
      }
      const { bookingId, rating, comment } = data || {};
      const booking = db.bookings.find(b => b.id === bookingId);
      if (!booking) {
        return { error: 'Booking not found' };
      }
      if (booking.ownerId !== user.id) {
        return { error: 'Only the booking owner can leave a review' };
      }
      if (booking.reviewed) {
        return { error: 'Booking already reviewed' };
      }
      const numericRating = parseFloat(rating);
      if (isNaN(numericRating) || numericRating < 1 || numericRating > 5) {
        return { error: 'Rating must be a number between 1 and 5' };
      }
      const review = {
        id: localGenerateId(),
        bookingId,
        hostId: booking.hostId,
        ownerId: booking.ownerId,
        rating: numericRating,
        comment: comment || '',
        createdAt: new Date().toISOString(),
      };
      db.reviews.push(review);
      booking.reviewed = true;
      // Update host and pet ratings
      const host = db.users.find(u => u.id === booking.hostId);
      host.hostRating.total += numericRating;
      host.hostRating.count += 1;
      const owner = db.users.find(u => u.id === booking.ownerId);
      owner.petRating.total += numericRating;
      owner.petRating.count += 1;
      saveLocalDB(db);
      return { message: 'Review submitted' };
    }
    return { error: 'Not found' };
  } catch (err) {
    return { error: 'Internal error' };
  }
}