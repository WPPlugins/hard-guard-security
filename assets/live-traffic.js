(function () {
	'use strict';

	if (!window.wpguardLiveTraffic || !window.fetch || !window.sessionStorage) {
		return;
	}

	var config = window.wpguardLiveTraffic;
	var storageKey = 'wpguardLiveVisitorId';
	var visitorId = '';
	var stopped = false;
	var timer = null;

	try {
		visitorId = window.sessionStorage.getItem(storageKey) || '';
		if (!visitorId) {
			if (window.crypto && typeof window.crypto.randomUUID === 'function') {
				visitorId = window.crypto.randomUUID().replace(/-/g, '');
			} else {
				visitorId = String(Date.now()) + Math.random().toString(36).slice(2) + Math.random().toString(36).slice(2);
			}
			window.sessionStorage.setItem(storageKey, visitorId);
		}
	} catch (e) {
		visitorId = String(Date.now()) + Math.random().toString(36).slice(2);
	}

	function stop() {
		stopped = true;
		if (timer) {
			window.clearInterval(timer);
			timer = null;
		}
	}

	function ping() {
		if (stopped || document.visibilityState === 'hidden') {
			return;
		}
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
			/* A cached page can contain the temporary monitor script after monitoring ended.
			 * Stop immediately on 403 so that stale cached HTML cannot keep generating requests. */
			if (response.status === 403) {
				stop();
			}
		}).catch(function () {});
	}

	ping();
	timer = window.setInterval(ping, Math.max(8000, Number(config.interval) || 20000));
	document.addEventListener('visibilitychange', function () {
		if (document.visibilityState === 'visible') {
			ping();
		}
	});
}());
