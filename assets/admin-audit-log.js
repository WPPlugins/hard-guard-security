(function () {
	'use strict';

	function openDialog(id) {
		var dialog = document.getElementById(id);
		if (!dialog) {
			return;
		}
		if (typeof dialog.showModal === 'function') {
			dialog.showModal();
		} else {
			dialog.setAttribute('open', 'open');
		}
	}

	document.addEventListener('click', function (event) {
		var row = event.target.closest('[data-audit-dialog]');
		if (row && !event.target.closest('a,button,input,select,textarea,label')) {
			openDialog(row.getAttribute('data-audit-dialog'));
			return;
		}
		var close = event.target.closest('.wpguard-audit-dialog-close');
		if (close) {
			var dialog = close.closest('dialog');
			if (dialog && typeof dialog.close === 'function') {
				dialog.close();
			} else if (dialog) {
				dialog.removeAttribute('open');
			}
		}
	});

	document.addEventListener('keydown', function (event) {
		var row = event.target.closest('[data-audit-dialog]');
		if (row && (event.key === 'Enter' || event.key === ' ')) {
			event.preventDefault();
			openDialog(row.getAttribute('data-audit-dialog'));
		}
	});

	var requestedEvent = new URLSearchParams(window.location.search).get('event_id');
	if (requestedEvent) {
		openDialog('wpguard-event-' + requestedEvent + '-0');
	}

	document.querySelectorAll('.wpguard-audit-dialog').forEach(function (dialog) {
		dialog.addEventListener('click', function (event) {
			if (event.target === dialog && typeof dialog.close === 'function') {
				dialog.close();
			}
		});
	});
}());

(function () {
	'use strict';

	var root = document.getElementById('wpguard-live-traffic');
	if (!root || !window.fetch || typeof window.ajaxurl !== 'string') {
		return;
	}

	var nonce = root.getAttribute('data-nonce') || '';
	var messages = (window.wpguardAuditLog && window.wpguardAuditLog.liveTraffic) || {};
	var rows = root.querySelector('[data-live-rows]');
	var total = root.querySelector('[data-live-total]');
	var guests = root.querySelector('[data-live-guests]');
	var users = root.querySelector('[data-live-users]');
	var status = root.querySelector('[data-live-status]');
	var timer = null;
	var busy = false;
	var paused = false;
	var interval = 15000;

	function textCell(value) {
		var cell = document.createElement('td');
		cell.textContent = value || '—';
		return cell;
	}

	function visitorCell(visitor) {
		var cell = document.createElement('td');
		var strong = document.createElement('strong');
		if (visitor.user_id) {
			strong.textContent = visitor.username || visitor.display_name || messages.loggedInUser || 'Logged-in user';
			cell.appendChild(strong);
			if (visitor.role) {
				var small = document.createElement('small');
				small.textContent = visitor.role.replace(/_/g, ' ');
				cell.appendChild(small);
			}
		} else {
			strong.textContent = messages.guest || 'Guest';
			cell.appendChild(strong);
		}
		return cell;
	}

	function pathCell(visitor) {
		var cell = document.createElement('td');
		var link = document.createElement('a');
		link.href = visitor.url || '#';
		link.target = '_blank';
		link.rel = 'noopener noreferrer';
		link.textContent = visitor.url || visitor.path || '/';
		cell.appendChild(link);
		return cell;
	}

	function activityCell(age) {
		var cell = document.createElement('td');
		var badge = document.createElement('span');
		age = Number(age) || 0;
		badge.className = age <= 15 ? 'wpguard-live-active' : 'wpguard-live-idle';
		badge.textContent = age <= 2 ? (messages.now || 'Now') : String(messages.secondsAgo || '%d sec ago').replace('%d', String(age));
		cell.appendChild(badge);
		return cell;
	}

	function render(data) {
		total.textContent = String(data.total || 0);
		guests.textContent = String(data.guests || 0);
		users.textContent = String(data.loggedIn || 0);
		status.textContent = messages.liveRefresh || 'Live · auto refresh';
		status.classList.add('is-active');
		rows.textContent = '';

		if (!Array.isArray(data.visitors) || data.visitors.length === 0) {
			var empty = document.createElement('tr');
			var cell = document.createElement('td');
			cell.colSpan = 5;
			cell.textContent = messages.noVisitors || 'No visitors have loaded or navigated to a monitored page in the last 75 seconds.';
			empty.appendChild(cell);
			rows.appendChild(empty);
			return;
		}

		data.visitors.forEach(function (visitor) {
			var row = document.createElement('tr');
			row.appendChild(visitorCell(visitor));
			var ip = textCell(visitor.ip || '—');
			if (visitor.ip) {
				ip.textContent = '';
				var code = document.createElement('code');
				code.textContent = visitor.ip;
				ip.appendChild(code);
			}
			row.appendChild(ip);
			row.appendChild(pathCell(visitor));
			row.appendChild(textCell(visitor.device || messages.unknownDevice || 'Unknown device'));
			row.appendChild(activityCell(visitor.age));
			rows.appendChild(row);
		});
	}

	function cancelTimer() {
		if (timer !== null) { window.clearTimeout(timer); timer = null; }
	}
	function schedule() {
		cancelTimer();
		if (!paused && !busy && document.visibilityState !== 'hidden') {
			timer = window.setTimeout(poll, interval);
		}
	}
	function poll() {
		cancelTimer();
		if (paused || busy || document.visibilityState === 'hidden') { return; }
		busy = true;
		var body = new URLSearchParams();
		body.set('action', 'wpguard_live_traffic_poll');
		body.set('nonce', nonce);
		window.fetch(window.ajaxurl, {
			method: 'POST',
			credentials: 'same-origin',
			headers: {'Content-Type': 'application/x-www-form-urlencoded; charset=UTF-8'},
			body: body.toString()
		}).then(function (response) {
			return response.json();
		}).then(function (payload) {
			if (!payload || !payload.success || !payload.data) { throw new Error('poll_failed'); }
			interval = Math.max(15000, Number(payload.data.interval) || 15000);
			render(payload.data);
		}).catch(function () {
			status.textContent = messages.interrupted || 'Connection interrupted';
			status.classList.remove('is-active');
		}).then(function () {
			busy = false;
			schedule();
		});
	}

	poll();
	document.addEventListener('visibilitychange', function () {
		if (document.visibilityState === 'visible') { poll(); } else { cancelTimer(); }
	});
	window.addEventListener('pagehide', function () { paused = true; cancelTimer(); });
	window.addEventListener('pageshow', function (event) { paused = false; if (event.persisted) { poll(); } });
}());
