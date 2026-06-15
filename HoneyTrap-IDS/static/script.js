// ============================================================================
// HoneyTrap IDS - JavaScript Functions
// ============================================================================

/**
 * Format ISO timestamp to readable format
 */
function formatTimestamp(isoString) {
    const date = new Date(isoString);
    const options = {
        year: 'numeric',
        month: 'short',
        day: 'numeric',
        hour: '2-digit',
        minute: '2-digit',
        second: '2-digit'
    };
    return date.toLocaleDateString('en-US', options);
}

/**
 * Highlight alert rows in the logs table
 */
function highlightAlerts() {
    const rows = document.querySelectorAll('.logs-table tbody tr');
    rows.forEach(row => {
        const eventType = row.querySelector('.event-type')?.textContent;
        if (eventType && eventType.includes('ALERT')) {
            row.classList.add('alert-row');
        }
    });
}

/**
 * Real-time log refresh
 */
function refreshLogs() {
    fetch('/api/logs')
        .then(response => response.json())
        .then(data => {
            console.log('Logs updated:', data.length, 'events');
            // Auto-refresh is handled by page reload in dashboard
        })
        .catch(error => console.error('Error fetching logs:', error));
}

/**
 * Get statistics from API
 */
function getStats() {
    fetch('/api/stats')
        .then(response => response.json())
        .then(data => {
            console.log('System Statistics:', data);
            updateStatistics(data);
        })
        .catch(error => console.error('Error fetching statistics:', error));
}

/**
 * Update statistics display
 */
function updateStatistics(stats) {
    // Update DOM elements if they exist
    const alertCount = document.querySelector('.alert-count');
    const totalCount = document.getElementById('total-count');
    
    if (alertCount) {
        alertCount.textContent = stats.total_alerts;
    }
    
    if (totalCount) {
        totalCount.textContent = stats.total_events;
    }
}

/**
 * Copy text to clipboard
 */
function copyToClipboard(text, button) {
    navigator.clipboard.writeText(text).then(() => {
        const originalText = button.textContent;
        button.textContent = '✓ Copied!';
        setTimeout(() => {
            button.textContent = originalText;
        }, 2000);
    }).catch(error => {
        console.error('Error copying to clipboard:', error);
    });
}

/**
 * Export logs as JSON
 */
function exportLogsAsJSON() {
    fetch('/api/logs')
        .then(response => response.json())
        .then(data => {
            const dataStr = JSON.stringify(data, null, 2);
            const dataBlob = new Blob([dataStr], { type: 'application/json' });
            const url = URL.createObjectURL(dataBlob);
            const link = document.createElement('a');
            link.href = url;
            link.download = 'honeytrap_logs.json';
            link.click();
            URL.revokeObjectURL(url);
        })
        .catch(error => {
            console.error('Error exporting logs:', error);
            alert('Failed to export logs');
        });
}

/**
 * Clear logs with confirmation
 */
function clearLogs() {
    if (confirm('⚠️ WARNING: This will permanently delete all logs. Are you sure?')) {
        fetch('/api/clear-logs', {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json'
            }
        })
        .then(response => response.json())
        .then(data => {
            if (data.status === 'success') {
                alert('✓ Logs cleared successfully');
                setTimeout(() => {
                    location.reload();
                }, 500);
            }
        })
        .catch(error => {
            console.error('Error clearing logs:', error);
            alert('Failed to clear logs');
        });
    }
}

/**
 * Initialize page
 */
document.addEventListener('DOMContentLoaded', function() {
    // Highlight alert rows
    highlightAlerts();
    
    // Get initial statistics
    getStats();
    
    // Set up log search and filter if on logs page
    const searchBox = document.getElementById('search-box');
    const filterType = document.getElementById('filter-type');
    
    if (searchBox && filterType) {
        setupLogFiltering();
    }
    
    // Log page view
    console.log('🍯 HoneyTrap IDS - Page loaded at', new Date().toISOString());
});

/**
 * Set up log filtering functionality
 */
function setupLogFiltering() {
    const searchBox = document.getElementById('search-box');
    const filterType = document.getElementById('filter-type');
    const logsTable = document.getElementById('logs-tbody');
    
    if (!logsTable) return;
    
    const logRows = Array.from(logsTable.querySelectorAll('.log-row'));
    
    function filterLogs() {
        const searchTerm = searchBox.value.toLowerCase();
        const selectedType = filterType.value;
        let visibleCount = 0;
        
        logRows.forEach(row => {
            const type = row.dataset.type;
            const description = (row.dataset.description || '').toLowerCase();
            const ip = (row.dataset.ip || '').toLowerCase();
            const timestamp = (row.dataset.timestamp || '').toLowerCase();
            
            const matchesSearch = 
                description.includes(searchTerm) || 
                ip.includes(searchTerm) || 
                timestamp.includes(searchTerm);
            
            const matchesType = !selectedType || type === selectedType;
            
            if (matchesSearch && matchesType) {
                row.style.display = '';
                visibleCount++;
            } else {
                row.style.display = 'none';
            }
        });
        
        const displayedCount = document.getElementById('displayed-count');
        if (displayedCount) {
            displayedCount.textContent = visibleCount;
        }
    }
    
    // Add event listeners
    searchBox.addEventListener('input', filterLogs);
    filterType.addEventListener('change', filterLogs);
}

/**
 * Logout function
 */
function logout() {
    if (confirm('Are you sure you want to logout?')) {
        window.location.href = '/logout';
    }
}

/**
 * Show notification toast
 */
function showNotification(message, type = 'info', duration = 3000) {
    const toast = document.createElement('div');
    toast.className = `toast toast-${type}`;
    toast.textContent = message;
    toast.style.cssText = `
        position: fixed;
        bottom: 20px;
        right: 20px;
        padding: 1rem;
        background: ${type === 'error' ? '#dc2626' : type === 'success' ? '#16a34a' : '#0891b2'};
        color: white;
        border-radius: 6px;
        z-index: 1000;
        animation: slideIn 0.3s ease;
        box-shadow: 0 4px 12px rgba(0,0,0,0.2);
    `;
    
    document.body.appendChild(toast);
    
    setTimeout(() => {
        toast.style.animation = 'slideOut 0.3s ease';
        setTimeout(() => toast.remove(), 300);
    }, duration);
}

/**
 * Add CSS animations for notifications
 */
const style = document.createElement('style');
style.textContent = `
    @keyframes slideIn {
        from {
            transform: translateX(400px);
            opacity: 0;
        }
        to {
            transform: translateX(0);
            opacity: 1;
        }
    }
    
    @keyframes slideOut {
        from {
            transform: translateX(0);
            opacity: 1;
        }
        to {
            transform: translateX(400px);
            opacity: 0;
        }
    }
`;
document.head.appendChild(style);

// ============================================================================
// Page-Specific Initialization
// ============================================================================

/**
 * Initialize dashboard auto-refresh (if on dashboard)
 */
if (document.querySelector('.dashboard-section')) {
    // Already set by page meta-refresh, this is backup
    console.log('📊 Dashboard page loaded');
}

/**
 * Initialize logs page (if on logs page)
 */
if (document.querySelector('.logs-section')) {
    console.log('📋 Logs page loaded');
    highlightAlerts();
}

/**
 * Initialize admin page (if on admin page)
 */
if (document.querySelector('.admin-section')) {
    console.log('🔐 Admin panel loaded');
}

// ============================================================================
// Utility Functions
// ============================================================================

/**
 * Get query parameter from URL
 */
function getQueryParam(name) {
    const url = new URL(window.location);
    return url.searchParams.get(name);
}

/**
 * Format bytes to human readable format
 */
function formatBytes(bytes, decimals = 2) {
    if (bytes === 0) return '0 Bytes';
    
    const k = 1024;
    const dm = decimals < 0 ? 0 : decimals;
    const sizes = ['Bytes', 'KB', 'MB', 'GB'];
    const i = Math.floor(Math.log(bytes) / Math.log(k));
    
    return parseFloat((bytes / Math.pow(k, i)).toFixed(dm)) + ' ' + sizes[i];
}

/**
 * Sanitize HTML input
 */
function sanitizeHtml(html) {
    const temp = document.createElement('div');
    temp.textContent = html;
    return temp.innerHTML;
}

/**
 * Log to console with HoneyTrap prefix
 */
function htLog(message, type = 'log') {
    const timestamp = new Date().toISOString();
    const prefix = '🍯 [HoneyTrap]';
    
    switch(type) {
        case 'error':
            console.error(`${prefix} ERROR [${timestamp}]:`, message);
            break;
        case 'warning':
            console.warn(`${prefix} WARNING [${timestamp}]:`, message);
            break;
        case 'info':
            console.info(`${prefix} INFO [${timestamp}]:`, message);
            break;
        default:
            console.log(`${prefix} [${timestamp}]:`, message);
    }
}

// Log initialization
console.log('%c🍯 HoneyTrap IDS Client Loaded', 'color: #fbbf24; font-size: 14px; font-weight: bold;');
console.log('%cIntrusion Detection System Active', 'color: #2563eb; font-style: italic;');
