(function () {
	'use strict';

	if (!window.wpguardLiveTraffic || !window.fetch) {
		return;
	}

	var config = window.wpguardLiveTraffic;
	var storageKey = 'wpguardLiveVisitorId';
	var visitorId = '';
	var stopped = false;
	var paused = false;
	var busy = false;
	var timer = null;
	var base = Math.max(30000, Number(config.interval) || 30000);
	var delay = base;
	var nextAt = 0;

	function newId() {
		if (window.crypto && typeof window.crypto.randomUUID === 'function') {
			return window.crypto.randomUUID().replace(/-/g, '');
		}
		return String(Date.now()) + Math.random().toString(36).slice(2) + Math.random().toString(36).slice(2);
	}
	try {
		visitorId = window.sessionStorage.getItem(storageKey) || newId();
		window.sessionStorage.setItem(storageKey, visitorId);
	} catch (e) {
		visitorId = newId();
	}

	function cancelTimer() {
		if (timer !== null) {
			window.clearTimeout(timer);
			timer = null;
		}
	}
	function stop() {
		stopped = true;
		cancelTimer();
	}
	function schedule() {
		cancelTimer();
		if (stopped || paused || busy || document.visibilityState === 'hidden') {
			return;
		}
		timer = window.setTimeout(ping, Math.max(0, nextAt - Date.now()));
	}
	function backoff() {
		delay = Math.min(Math.max(base, 120000), Math.max(base, delay * 2));
	}
	function ping() {
		timer = null;
		if (stopped || paused || busy || document.visibilityState === 'hidden') {
			return;
		}
		busy = true;
		var body = new URLSearchParams();
		body.set('action', config.action);
		body.set('token', config.token);
		body.set('visitor_id', visitorId);
		body.set('path', window.location.pathname + window.location.search);

		window.fetch(config.ajaxUrl, {
			method: 'POST',
			credentials: 'same-origin',
			headers: {'Content-Type': 'application/x-www-form-urlencoded; charset=UTF-8'},
			body: body.toString(),
			keepalive: true
		}).then(function (response) {
			if (response.status === 403) {
				stop(); // A stale cached page must not keep sending heartbeats.
			} else if (response.ok) {
				delay = base;
			} else {
				backoff(); // Includes 429 and server-side failures.
			}
		}).catch(backoff).then(function () {
			busy = false;
			nextAt = Date.now() + delay + Math.floor(Math.random() * 5000);
			schedule();
		});
	}

	nextAt = Date.now() + Math.floor(Math.random() * 1000);
	schedule();
	document.addEventListener('visibilitychange', schedule);
	window.addEventListener('pagehide', function () { paused = true; cancelTimer(); });
	window.addEventListener('pageshow', function () { paused = false; schedule(); });
}());
