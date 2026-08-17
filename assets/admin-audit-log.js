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
