/**
 * SilverEase API Client
 * Connects the SilverEase frontend to the Flask REST backend.
 */
const API = (() => {
  // Automatically determine backend API base URL
  const getBaseUrl = () => {
    if (typeof window !== 'undefined' && window.location.protocol.startsWith('http')) {
      if (window.location.port === '5000') {
        return `${window.location.origin}/api`;
      }
    }
    return 'http://127.0.0.1:5000/api';
  };

  let API_URL = getBaseUrl();

  const getToken = () => {
    try {
      return localStorage.getItem('silverease_token');
    } catch (e) {
      return null;
    }
  };

  const setToken = (token) => {
    try {
      if (token) {
        localStorage.setItem('silverease_token', token);
      } else {
        localStorage.removeItem('silverease_token');
      }
    } catch (e) {}
  };

  const getHeaders = (extraHeaders = {}) => {
    const headers = { ...extraHeaders };
    if (!headers['Content-Type'] && !(extraHeaders.body instanceof FormData)) {
      headers['Content-Type'] = 'application/json';
    }

    const token = getToken();
    if (token) {
      headers['Authorization'] = `Bearer ${token}`;
    }
    return headers;
  };

  async function request(endpoint, options = {}) {
    const url = `${API_URL}${endpoint}`;
    const isFormData = options.body instanceof FormData;
    const headers = getHeaders(options.headers || {});

    if (isFormData) {
      delete headers['Content-Type'];
    }

    const config = {
      ...options,
      headers
    };

    if (config.body && typeof config.body === 'object' && !isFormData) {
      config.body = JSON.stringify(config.body);
    }

    try {
      let response;
      try {
        response = await fetch(url, config);
      } catch (netErr) {
        // Retry once against localhost if 127.0.0.1 failed (or vice versa)
        const altBase = API_URL.includes('127.0.0.1')
          ? API_URL.replace('127.0.0.1', 'localhost')
          : API_URL.includes('localhost')
            ? API_URL.replace('localhost', '127.0.0.1')
            : null;
        if (altBase) {
          response = await fetch(`${altBase}${endpoint}`, config);
          API_URL = altBase;
        } else {
          throw netErr;
        }
      }
      const contentType = response.headers.get('content-type') || '';

      if (contentType.includes('text/csv')) {
        return await response.text();
      }

      const data = await response.json().catch(() => ({}));
      if (!response.ok) {
        const errorMsg = data.error || `HTTP ${response.status}: ${response.statusText}`;
        const error = new Error(errorMsg);
        error.status = response.status;
        error.data = data;
        throw error;
      }
      return data;
    } catch (err) {
      if (err instanceof TypeError || (err && /failed to fetch|networkerror|load failed/i.test(err.message))) {
        const msg = `Cannot reach the SilverEase backend server (${API_URL}). Please start the backend server (Backend/start_server.bat) and open http://127.0.0.1:5000.`;
        console.warn(`[SilverEase API] ${options.method || 'GET'} ${endpoint} network error:`, msg);
        throw new Error(msg);
      }
      console.warn(`[SilverEase API] ${options.method || 'GET'} ${endpoint} failed:`, err.message);
      throw err;
    }
  }

  // -------------------------------------------------------------------------
  // Public Client Methods
  // -------------------------------------------------------------------------
  const client = {
    API_URL,
    getToken,
    setToken,

    // Health
    health: () => request('/health', { method: 'GET' }),

    // Auth
    loginOtpSend: (payload) => request('/auth/otp/send', { method: 'POST', body: payload }),
    loginOtpVerify: (payload) => request('/auth/otp/verify', { method: 'POST', body: payload }),
    loginPasscode: (payload) => request('/auth/passcode', { method: 'POST', body: payload }),
    loginCaregiver: (payload) => request('/auth/caregiver', { method: 'POST', body: payload }),
    registerCaregiver: (payload) => request('/auth/caregiver/register', { method: 'POST', body: payload }),
    getMe: () => request('/auth/me', { method: 'GET' }),
    logout: () => {
      const p = request('/auth/logout', { method: 'POST' }).catch(() => ({}));
      setToken(null);
      return p;
    },

    // Patients
    getPatients: () => request('/patients', { method: 'GET' }),
    getPatient: (id) => request(`/patients/${id}`, { method: 'GET' }),
    createPatient: (payload) => request('/patients', { method: 'POST', body: payload }),
    updatePatient: (id, payload) => request(`/patients/${id}`, { method: 'PUT', body: payload }),
    deletePatient: (id) => request(`/patients/${id}`, { method: 'DELETE' }),

    // Family Members
    getFamily: () => request('/family', { method: 'GET' }),
    addFamily: (payload) => request('/family', { method: 'POST', body: payload }),
    updateFamily: (id, payload) => request(`/family/${id}`, { method: 'PUT', body: payload }),
    deleteFamily: (id) => request(`/family/${id}`, { method: 'DELETE' }),

    // Medication Schedule
    getMedications: (patientId) => request(`/patients/${patientId}/medications`, { method: 'GET' }),
    addMedication: (patientId, payload) => request(`/patients/${patientId}/medications`, { method: 'POST', body: payload }),
    deleteMedication: (medId) => request(`/medications/${medId}`, { method: 'DELETE' }),
    verifyMedication: (medId, payload) => request(`/medications/${medId}/verify`, { method: 'POST', body: payload }),
    missMedication: (medId) => request(`/medications/${medId}/miss`, { method: 'POST' }),

    // Logs, Photos, Adherence & SOS
    getLogs: (patientId, limit = 100) => request(`/patients/${patientId}/logs?limit=${limit}`, { method: 'GET' }),
    getPhotos: (patientId, includeImage = true) => request(`/patients/${patientId}/photos?includeImage=${includeImage}`, { method: 'GET' }),
    getPhoto: (photoId) => request(`/photos/${photoId}`, { method: 'GET' }),
    getAdherence: (patientId) => request(`/patients/${patientId}/adherence`, { method: 'GET' }),
    triggerSos: (payload) => request('/sos', { method: 'POST', body: payload }),
  };

  return client;
})();

if (typeof window !== 'undefined') {
  window.API = API;
}
