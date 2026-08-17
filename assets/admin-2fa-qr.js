(function () {
    'use strict';

    function renderQrCode(container) {
        var uri = container.getAttribute('data-wpguard-qr-uri') || '';
        if (!uri || !window.WPGuardQR || !window.WPGuardQR.QRCode) {
            container.classList.add('wpguard-qr-error');
            container.textContent = container.getAttribute('data-error-text') || 'The QR code could not be generated.';
            return;
        }

        try {
            var qr = new window.WPGuardQR.QRCode(-1, window.WPGuardQR.ErrorCorrectLevel.M);
            qr.addData(uri);
            qr.make();

            var count = qr.getModuleCount();
            var quiet = 4;
            var size = count + quiet * 2;
            var namespace = 'http://www.w3.org/2000/svg';
            var svg = document.createElementNS(namespace, 'svg');
            svg.setAttribute('viewBox', '0 0 ' + size + ' ' + size);
            svg.setAttribute('role', 'img');
            svg.setAttribute('aria-label', container.getAttribute('data-label') || 'Authenticator setup QR code');
            svg.setAttribute('shape-rendering', 'crispEdges');
            svg.setAttribute('focusable', 'false');

            var background = document.createElementNS(namespace, 'rect');
            background.setAttribute('width', String(size));
            background.setAttribute('height', String(size));
            background.setAttribute('fill', '#fff');
            svg.appendChild(background);

            var pathData = [];
            for (var row = 0; row < count; row += 1) {
                for (var col = 0; col < count; col += 1) {
                    if (qr.isDark(row, col)) {
                        pathData.push('M' + (col + quiet) + ' ' + (row + quiet) + 'h1v1h-1z');
                    }
                }
            }

            var path = document.createElementNS(namespace, 'path');
            path.setAttribute('d', pathData.join(''));
            path.setAttribute('fill', '#000');
            svg.appendChild(path);

            container.replaceChildren(svg);
            container.classList.add('wpguard-qr-ready');
        } catch (error) {
            container.classList.add('wpguard-qr-error');
            container.textContent = container.getAttribute('data-error-text') || 'The QR code could not be generated.';
        }
    }

    function copySecret(button) {
        var selector = button.getAttribute('data-copy-target');
        var target = selector ? document.querySelector(selector) : null;
        if (!target) {
            return;
        }
        var text = target.textContent || '';
        if (!text) {
            return;
        }
        var successText = button.getAttribute('data-success-text') || 'Copied';
        var originalText = button.textContent;
        var showSuccess = function () {
            button.textContent = successText;
            window.setTimeout(function () {
                button.textContent = originalText;
            }, 1600);
        };

        if (navigator.clipboard && window.isSecureContext) {
            navigator.clipboard.writeText(text).then(showSuccess).catch(function () {});
            return;
        }

        var input = document.createElement('textarea');
        input.value = text;
        input.setAttribute('readonly', 'readonly');
        input.style.position = 'fixed';
        input.style.opacity = '0';
        document.body.appendChild(input);
        input.select();
        try {
            if (document.execCommand('copy')) {
                showSuccess();
            }
        } catch (error) {
            // Manual copying remains available when browser clipboard access is blocked.
        }
        input.remove();
    }

    document.addEventListener('DOMContentLoaded', function () {
        document.querySelectorAll('[data-wpguard-qr-uri]').forEach(renderQrCode);
        document.querySelectorAll('[data-copy-target]').forEach(function (button) {
            button.addEventListener('click', function () {
                copySecret(button);
            });
        });
    });
}());
