(function () {
	'use strict';

	function activate(root) {
		var containers = (root || document).querySelectorAll('.wpguard-antispam-fields[data-wpguard-antispam-token]');
		containers.forEach(function (container) {
			var field = container.querySelector('.wpguard-antispam-js');
			if (field) {
				field.value = container.getAttribute('data-wpguard-antispam-token') || '';
			}
		});
	}

	if (document.readyState === 'loading') {
		document.addEventListener('DOMContentLoaded', function () { activate(document); });
	} else {
		activate(document);
	}

	if ('MutationObserver' in window) {
		new MutationObserver(function (mutations) {
			mutations.forEach(function (mutation) {
				mutation.addedNodes.forEach(function (node) {
					if (node.nodeType === 1) {
						activate(node.matches && node.matches('.wpguard-antispam-fields') ? node.parentNode : node);
					}
				});
			});
		}).observe(document.documentElement, { childList: true, subtree: true });
	}
}());
