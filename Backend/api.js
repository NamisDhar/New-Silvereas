/**
 * SilverEase API Client
 * Connects the SilverEase frontend to the Flask REST backend.
 * Includes visitor tracking, telemetry, lead capture, and analytics integrations.
 */
const API = (() => {
  // Automatically determine backend API base URL
  const getBaseUrl = () => {
    if (typeof window !== 'undefined' && window.location.protocol.startsWith('http')) {
      if (window.location.port === '5000') {
        return `${window.location.origin}/api`;
      }
    }
    return 'http://localhost:5000/api';
  };

  const API_URL = getBaseUrl();

  const genUUID = () => {
    return 'xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx'.replace(/[xy]/g, (c) => {
      const r = (Math.random() * 16) | 0;
      const v = c === 'x' ? r : (r & 0x3) | 0x8;
      return v.toString(16);
    });
  };

  // Persistent anonymous visitor identifier (stored across browser sessions)
  const getVisitorId = () => {
    try {
      let vid = localStorage.getItem('silverease_visitor_id');
      if (!vid) {
        vid = 'v_' + genUUID();
        localStorage.setItem('silverease_visitor_id', vid);
      }
      return vid;
    } catch (e) {
      return 'v_anon';
    }
  };

  // Ephemeral session identifier (cleared when browser tab/window is closed)
  const getSessionId = () => {
    try {
      let sid = sessionStorage.getItem('silverease_session_id');
      if (!sid) {
        sid = 's_' + genUUID();
        sessionStorage.setItem('silverease_session_id', sid);
      }
      return sid;
    } catch (e) {
      return 's_anon';
    }
  };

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
    
    // Automatically attach visitor telemetry headers
    headers['X-Visitor-Id'] = getVisitorId();
    headers['X-Session-Id'] = getSessionId();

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
      const response = await fetch(url, config);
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
    getVisitorId,
    getSessionId,

    // Health
    health: () => request('/health', { method: 'GET' }),

    // Auth
    loginOtpSend: (payload) => request('/auth/otp/send', { method: 'POST', body: payload }),
    loginOtpVerify: (payload) => request('/auth/otp/verify', { method: 'POST', body: payload }),
    loginPasscode: (payload) => request('/auth/passcode', { method: 'POST', body: payload }),
    loginCaregiver: (payload) => request('/auth/caregiver', { method: 'POST', body: payload }),
    registerCaregiver: (payload) => request('/auth/caregiver/register', { method: 'POST', body: payload }),
    loginNurse: (payload) => request('/auth/nurse', { method: 'POST', body: payload }),
    getMe: () => request('/auth/me', { method: 'GET' }),
    logout: () => {
      const p = request('/auth/logout', { method: 'POST' }).catch(() => ({}));
      setToken(null);
      return p;
    },

    // Patient Registration via Caretaker OTP
    registerPatientOtpSend: (payload) => request('/patients/register/otp/send', { method: 'POST', body: payload }),
    registerPatientOtpVerify: (payload) => request('/patients/register/otp/verify', { method: 'POST', body: payload }),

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

    // Logs, Photos, Adherence
    getLogs: (patientId, limit = 100) => request(`/patients/${patientId}/logs?limit=${limit}`, { method: 'GET' }),
    getPhotos: (patientId, includeImage = true) => request(`/patients/${patientId}/photos?includeImage=${includeImage}`, { method: 'GET' }),
    getPhoto: (photoId) => request(`/photos/${photoId}`, { method: 'GET' }),
    getAdherence: (patientId) => request(`/patients/${patientId}/adherence`, { method: 'GET' }),

    // Prescription OCR & SOS
    ocrScan: (file) => {
      const formData = new FormData();
      if (file) formData.append('file', file);
      return request('/ocr/scan', { method: 'POST', body: formData });
    },
    triggerSos: (payload) => request('/sos', { method: 'POST', body: payload }),

    // -----------------------------------------------------------------------
    // Visitor Telemetry & Event Tracking
    // -----------------------------------------------------------------------
    trackPageView: (pageUrl = window.location.pathname, metadata = {}) => {
      const payload = {
        visitorId: getVisitorId(),
        sessionId: getSessionId(),
        eventName: 'page_view',
        category: 'navigation',
        pageUrl: pageUrl,
        metaData: {
          screenWidth: typeof window !== 'undefined' ? window.innerWidth : null,
          screenHeight: typeof window !== 'undefined' ? window.innerHeight : null,
          language: typeof navigator !== 'undefined' ? navigator.language : null,
          referrer: typeof document !== 'undefined' ? document.referrer : '',
          ...metadata,
        },
      };
      return request('/analytics/track', { method: 'POST', body: payload }).catch(() => ({}));
    },

    trackEvent: (eventName, category = 'engagement', metadata = {}) => {
      const payload = {
        visitorId: getVisitorId(),
        sessionId: getSessionId(),
        eventName: eventName,
        category: category,
        pageUrl: typeof window !== 'undefined' ? window.location.pathname + window.location.hash : '/',
        metaData: metadata,
      };
      return request('/analytics/track', { method: 'POST', body: payload }).catch(() => ({}));
    },

    // -----------------------------------------------------------------------
    // Leads & Inquiries
    // -----------------------------------------------------------------------
    submitLead: (leadData) => {
      const payload = {
        visitorId: getVisitorId(),
        ...leadData,
      };
      return request('/leads', { method: 'POST', body: payload });
    },
    submitInquiry: (leadData) => client.submitLead(leadData),
    getLeads: (params = {}) => {
      const qs = new URLSearchParams(params).toString();
      return request(`/leads${qs ? '?' + qs : ''}`, { method: 'GET' });
    },
    getLead: (id) => request(`/leads/${id}`, { method: 'GET' }),
    updateLead: (id, data) => request(`/leads/${id}`, { method: 'PATCH', body: data }),
    deleteLead: (id) => request(`/leads/${id}`, { method: 'DELETE' }),

    // -----------------------------------------------------------------------
    // Newsletter Subscriptions
    // -----------------------------------------------------------------------
    subscribeNewsletter: (payload) => request('/newsletter/subscribe', { method: 'POST', body: payload }),
    getNewsletterSubscribers: () => request('/newsletter/subscribers', { method: 'GET' }),

    // -----------------------------------------------------------------------
    // Analytics Dashboard & Exports
    // -----------------------------------------------------------------------
    getAnalyticsOverview: () => request('/analytics/overview', { method: 'GET' }),
    getVisitors: (params = {}) => {
      const qs = new URLSearchParams(params).toString();
      return request(`/analytics/visitors${qs ? '?' + qs : ''}`, { method: 'GET' });
    },
    getVisitorEvents: (params = {}) => {
      const qs = new URLSearchParams(params).toString();
      return request(`/analytics/events${qs ? '?' + qs : ''}`, { method: 'GET' });
    },
    exportAnalytics: (type = 'visitors', format = 'json') => {
      return request(`/analytics/export?type=${type}&format=${format}`, { method: 'GET' });
    },
  };

  // Automatic pageview tracking on page load in browser
  if (typeof window !== 'undefined') {
    window.addEventListener('DOMContentLoaded', () => {
      try {
        client.trackPageView(window.location.pathname + window.location.hash);
      } catch (e) {}
    });
  }

  return client;
})();

if (typeof window !== 'undefined') {
  window.API = API;
}
