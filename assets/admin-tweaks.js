(function () {
	'use strict';
	var form = document.querySelector('.wpguard-tweaks-form');
	if (!form) {
		return;
	}
	form.addEventListener('submit', function (event) {
		var plugins = form.querySelector('input[name="tweak_disable_php_plugins"]');
		var themes = form.querySelector('input[name="tweak_disable_php_themes"]');
		if ((plugins && plugins.checked) || (themes && themes.checked)) {
			var message = window.wpguardTweaks && window.wpguardTweaks.highRiskConfirm ? window.wpguardTweaks.highRiskConfirm : 'These high-risk rules can break plugins or themes that use direct PHP endpoints. Apply them now?';
			if (!window.confirm(message)) {
				event.preventDefault();
			}
		}
	});
}());
