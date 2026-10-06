(function () {
	'use strict';

	function confirmationMessage(element) {
		return element ? String(element.getAttribute('data-wpguard-confirm') || '') : '';
	}

	document.addEventListener('submit', function (event) {
		var form = event.target;
		if (!(form instanceof HTMLFormElement)) {
			return;
		}
		var message = confirmationMessage(form);
		if (message && !window.confirm(message)) {
			event.preventDefault();
		}
	});

	document.addEventListener('click', function (event) {
		var trigger = event.target.closest('[data-wpguard-confirm]');
		if (!trigger || trigger instanceof HTMLFormElement) {
			return;
		}
		var message = confirmationMessage(trigger);
		if (message && !window.confirm(message)) {
			event.preventDefault();
			event.stopPropagation();
		}
	});
}());
