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
function createTextElement(tagName, className, value) {
    const element = document.createElement(tagName);
    if (className) element.className = className;
    element.textContent = value == null ? '' : String(value);
    return element;
}

function showNoData(container, message) {
    container.replaceChildren(createTextElement('p', 'no-data', message));
}

function updateStatistics(stats) {
    const alertCount = document.querySelector('.alert-count');
    const totalCount = document.getElementById('total-count');
    const alertCountVal = document.getElementById('total-alerts-val');
    const totalCountVal = document.getElementById('total-events-val');
    const integrityBadge = document.getElementById('integrity-badge');
    const topIpsContainer = document.getElementById('top-ips-container');
    const topCountriesContainer = document.getElementById('top-countries-container');
    const mitreSummaryContainer = document.getElementById('mitre-summary-container');

    if (alertCount) alertCount.textContent = stats.total_alerts;
    if (totalCount) totalCount.textContent = stats.total_events;
    if (alertCountVal) alertCountVal.textContent = stats.total_alerts;
    if (totalCountVal) totalCountVal.textContent = stats.total_events;

    if (integrityBadge && stats.integrity_status) {
        if (stats.integrity_status === 'VALID') {
            integrityBadge.textContent = '🔒 SHA-256 VERIFIED';
            integrityBadge.style.color = '#10b981';
        } else {
            integrityBadge.textContent = '🚨 CHAIN COMPROMISED';
            integrityBadge.style.color = '#ef4444';
        }
    }

    if (topIpsContainer && stats.top_ips) {
        if (stats.top_ips.length === 0) {
            showNoData(topIpsContainer, 'No attacker IPs recorded yet');
        } else {
            const list = createTextElement('ul', 'top-ips-list', '');
            list.style.listStyle = 'none';
            list.style.padding = '0';
            stats.top_ips.forEach(item => {
                const row = document.createElement('li');
                row.style.display = 'flex';
                row.style.justifyContent = 'space-between';
                row.style.padding = '0.5rem 0';
                row.style.borderBottom = '1px solid rgba(255,255,255,0.1)';
                const address = document.createElement('span');
                address.appendChild(createTextElement('code', '', item.ip));
                row.append(address, createTextElement('span', 'badge-warning', `${item.count} events`));
                list.appendChild(row);
            });
            topIpsContainer.replaceChildren(list);
        }
    }

    if (topCountriesContainer && stats.top_countries) {
        if (stats.top_countries.length === 0) {
            showNoData(topCountriesContainer, 'No Geo-IP data recorded yet');
        } else {
            const list = createTextElement('ul', 'top-countries-list', '');
            list.style.listStyle = 'none';
            list.style.padding = '0';
            stats.top_countries.forEach(item => {
                const row = document.createElement('li');
                row.style.display = 'flex';
                row.style.justifyContent = 'space-between';
                row.style.padding = '0.5rem 0';
                row.style.borderBottom = '1px solid rgba(255,255,255,0.1)';
                row.append(
                    createTextElement('span', '', `🌐 ${item.country}`),
                    createTextElement('span', 'badge-info', `${item.count} attacks`)
                );
                list.appendChild(row);
            });
            topCountriesContainer.replaceChildren(list);
        }
    }

    if (mitreSummaryContainer && stats.mitre_summary) {
        if (stats.mitre_summary.length === 0) {
            showNoData(mitreSummaryContainer, 'No MITRE ATT&CK events mapped yet');
        } else {
            const table = createTextElement('table', 'logs-table', '');
            const head = document.createElement('thead');
            const headingRow = document.createElement('tr');
            ['Technique ID', 'Technique Name', 'Tactic', 'Count'].forEach(label => {
                headingRow.appendChild(createTextElement('th', '', label));
            });
            head.appendChild(headingRow);
            const body = document.createElement('tbody');
            stats.mitre_summary.forEach(item => {
                const row = document.createElement('tr');
                const idCell = document.createElement('td');
                idCell.appendChild(createTextElement('code', '', item.id));
                const nameCell = document.createElement('td');
                nameCell.appendChild(createTextElement('strong', '', item.name));
                const tacticCell = document.createElement('td');
                tacticCell.appendChild(createTextElement('span', 'badge-info', item.tactic));
                const countCell = document.createElement('td');
                countCell.appendChild(createTextElement('span', 'badge-warning', item.count));
                row.append(idCell, nameCell, tacticCell, countCell);
                body.appendChild(row);
            });
            table.append(head, body);
            mitreSummaryContainer.replaceChildren(table);
        }
    }
}

/**
 * Initialize Real-Time SSE Stream for live dashboard updates
/**
 * Prepend a dynamic log row when a new SSE intrusion event arrives
 */
function prependLogRow(data) {
    const logsTbody = document.getElementById('logs-tbody');
    if (logsTbody) {
        const tr = document.createElement('tr');
        const isCritical = data.severity === 'CRITICAL';
        tr.className = `log-row ${isCritical ? 'alert-row' : ''}`;
        tr.dataset.timestamp = data.timestamp || '';
        tr.dataset.type = data.event_type || '';
        tr.dataset.description = data.description || '';
        tr.dataset.ip = data.ip || '';
        tr.dataset.payload = data.payload || '';

        let badgeClass = 'badge-secondary';
        if (data.event_type === 'ALERT' || (data.event_type && data.event_type.startsWith('ALERT_'))) badgeClass = 'badge-danger';
        else if (data.event_type && (data.event_type.includes('TRAP') || data.event_type.includes('LOGIN'))) badgeClass = 'badge-warning';
        else if (data.event_type && data.event_type.includes('ADMIN')) badgeClass = 'badge-info';

        let severityClass = 'badge-secondary';
        let severityText = '🟢 LOW';
        if (data.severity === 'CRITICAL') {
            severityClass = 'badge-danger';
            severityText = '🔴 CRITICAL';
        } else if (data.severity === 'HIGH') {
            severityClass = 'badge-warning';
            severityText = '🟠 HIGH';
        } else if (data.severity === 'MEDIUM') {
            severityClass = 'badge-info';
            severityText = '🟡 MEDIUM';
        }

        const appendCell = (className) => {
            const cell = document.createElement('td');
            if (className) cell.className = className;
            tr.appendChild(cell);
            return cell;
        };
        appendCell('timestamp').textContent = (data.timestamp || '').slice(0, 19);
        appendCell('event-type').appendChild(createTextElement('span', badgeClass, data.event_type));
        appendCell('').appendChild(createTextElement('span', severityClass, severityText));

        const mitreCell = appendCell('');
        mitreCell.append(createTextElement('code', '', data.mitre_id || 'T1595'), document.createTextNode(' '));
        mitreCell.appendChild(createTextElement('small', '', `(${data.mitre_tactic || 'Recon'})`));

        const ipCell = appendCell('ip');
        ipCell.appendChild(createTextElement('code', '', data.ip));
        ipCell.appendChild(document.createElement('br'));
        ipCell.appendChild(createTextElement('small', '', `🌐 ${data.country || 'Local'}`));

        const pathCell = appendCell('path');
        pathCell.appendChild(createTextElement('code', '', `${data.method || 'GET'} ${data.url || '/'}`));

        const descriptionCell = appendCell('description');
        descriptionCell.appendChild(createTextElement('div', '', data.description));
        if (data.payload) {
            const payloadLine = createTextElement(
                'div',
                '',
                `Payload: ${data.payload.slice(0, 70)}${data.payload.length > 70 ? '...' : ''}`
            );
            payloadLine.style.fontSize = '0.78rem';
            payloadLine.style.color = 'var(--primary-cyan)';
            payloadLine.style.marginTop = '3px';
            const payloadCode = createTextElement('code', '', payloadLine.textContent);
            payloadLine.replaceChildren(payloadCode);
            descriptionCell.appendChild(payloadLine);
        }
        logsTbody.insertBefore(tr, logsTbody.firstChild);
    }
}

/**
 * Initialize Real-Time SSE Stream for live dashboard updates
 */
function initRealtimeStream() {
    if (typeof(EventSource) !== "undefined") {
        const source = new EventSource("/api/stream-alerts");
        
        source.onmessage = function(event) {
            try {
                const data = JSON.parse(event.data);
                console.log('⚡ Live SSE Intrusion Event Received:', data);
                
                // Show live toast for High/Critical threats
                if (data.severity === 'HIGH' || data.severity === 'CRITICAL') {
                    showNotification(`🚨 [${data.severity}] ${data.event_type} detected from ${data.ip} (${data.mitre_id || 'T1595'})`, 'error', 5000);
                }
                
                // Prepend to active logs table if viewing logs
                prependLogRow(data);

                // Refresh statistics
                getStats();
            } catch(e) {
                console.error('Error parsing SSE event:', e);
            }
        };
        
        source.onerror = function(err) {
            console.warn('SSE Stream Reconnecting...');
        };
    }
}

/**
 * Initialize page
 */
document.addEventListener('DOMContentLoaded', function() {
    highlightAlerts();
    getStats();
    initRealtimeStream();
    
    const searchBox = document.getElementById('search-box');
    const filterType = document.getElementById('filter-type');
    const clearLogsButton = document.getElementById('clear-logs-button');
    
    if (searchBox && filterType) {
        setupLogFiltering();
    }
    if (clearLogsButton) {
        clearLogsButton.addEventListener('click', clearLogs);
    }

    console.log('🍯 HoneyTrap IDS - Page initialized at', new Date().toISOString());
});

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
                'Content-Type': 'application/json',
                'X-CSRF-Token': document.querySelector('meta[name="csrf-token"]')?.content || ''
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
            const payload = (row.dataset.payload || '').toLowerCase();
            
            const matchesSearch = 
                description.includes(searchTerm) || 
                ip.includes(searchTerm) || 
                timestamp.includes(searchTerm) ||
                payload.includes(searchTerm);
            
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
