(function () {
	'use strict';

	if (typeof window.wpguardScanner === 'undefined') {
		return;
	}

	var config = window.wpguardScanner;
	var progressBox = document.getElementById('wpguard-scanner-progress');
	var running = false;
	var stopping = false;
	var stepInFlight = false;
	var pendingFilterUrl = '';
	var scanId = progressBox ? parseInt(progressBox.getAttribute('data-scan-id') || '0', 10) : 0;
	var startButtons = document.querySelectorAll('.wpguard-scanner-start');
	var databaseScanCheckbox = document.getElementById('wpguard-scanner-database-scan');
	var customPlugins = document.getElementById('wpguard-custom-plugins');
	var customThemes = document.getElementById('wpguard-custom-themes');
	var customUploads = document.getElementById('wpguard-custom-uploads');
	var customWpAdmin = document.getElementById('wpguard-custom-wp-admin');
	var customWpContent = document.getElementById('wpguard-custom-wp-content');
	var customWpIncludes = document.getElementById('wpguard-custom-wp-includes');
	var stopButton = document.getElementById('wpguard-scanner-stop');
	var activeStartButton = null;
	var activeStartButtonText = '';
	var bulkPanel = document.getElementById('wpguard-scanner-bulk-panel');
	var bulkResult = document.getElementById('wpguard-scanner-bulk-result');
	var selectedCount = document.getElementById('wpguard-scanner-selected-count');
	var selectAll = document.getElementById('wpguard-scanner-select-all');
	var findingCheckboxes = document.querySelectorAll('.wpguard-scanner-finding-select');
	var bulkButtons = document.querySelectorAll('.wpguard-scanner-bulk-action');

	var initialProgressBar = progressBox ? progressBox.querySelector('.wpguard-progress-track span[data-progress]') : null;
	if (initialProgressBar) {
		initialProgressBar.style.width = Math.max(0, Math.min(100, parseInt(initialProgressBar.getAttribute('data-progress') || '0', 10))) + '%';
	}

	function parseScannerJson(text) {
		var clean = String(text || '').replace(/^\uFEFF/, '').trim();
		try {
			return JSON.parse(clean);
		} catch (directError) {
			/*
			 * Some shared hosts prepend/append PHP warnings or proxy diagnostics to
			 * admin-ajax.php output. Recover the WordPress JSON object without
			 * accepting arbitrary non-JSON as a successful scanner response.
			 */
			var start = clean.indexOf('{"success"');
			while (start !== -1) {
				var depth = 0;
				var inString = false;
				var escaped = false;
				for (var i = start; i < clean.length; i += 1) {
					var ch = clean.charAt(i);
					if (inString) {
						if (escaped) { escaped = false; continue; }
						if (ch === '\\') { escaped = true; continue; }
						if (ch === '"') { inString = false; }
						continue;
					}
					if (ch === '"') { inString = true; continue; }
					if (ch === '{') { depth += 1; }
					if (ch === '}') {
						depth -= 1;
						if (depth === 0) {
							try {
								var candidate = JSON.parse(clean.slice(start, i + 1));
								if (candidate && Object.prototype.hasOwnProperty.call(candidate, 'success')) {
									return candidate;
								}
							} catch (candidateError) {}
							break;
						}
					}
				}
				start = clean.indexOf('{"success"', start + 1);
			}
			throw directError;
		}
	}

	function request(action, data) {
		var body = new URLSearchParams();
		body.append('action', action);
		body.append('nonce', config.nonce);
		Object.keys(data || {}).forEach(function (key) {
			body.append(key, data[key]);
		});
		return fetch(config.ajaxUrl, {
			method: 'POST',
			credentials: 'same-origin',
			cache: 'no-store',
			headers: {'Content-Type': 'application/x-www-form-urlencoded; charset=UTF-8'},
			body: body.toString()
		}).then(function (response) {
			return response.text().then(function (text) {
				var payload;
				try {
					payload = parseScannerJson(text);
				} catch (parseError) {
					var invalid = new Error(config.messages.invalidResponse + ' (HTTP ' + String(response.status || 0) + ')');
					invalid.wpguardHttpStatus = response.status;
					invalid.wpguardResponseText = text.slice(0, 1000);
					throw invalid;
				}
				return payload;
			});
		}).then(function (payload) {
			if (!payload || payload.success !== true) {
				var error = payload && payload.data && (payload.data.error || payload.data.message) ? (payload.data.error || payload.data.message) : config.messages.requestFailed;
				var exception = new Error(error);
				if (payload && payload.data) {
					exception.wpguardData = payload.data;
				}
				throw exception;
			}
			return payload.data;
		});
	}

	function wait(milliseconds) {
		return new Promise(function (resolve) {
			window.setTimeout(resolve, milliseconds);
		});
	}

	function selectedCustomScope() {
		return [customPlugins && customPlugins.checked ? 'plugins' : '', customThemes && customThemes.checked ? 'themes' : '', customUploads && customUploads.checked ? 'uploads' : '', customWpAdmin && customWpAdmin.checked ? 'wp-admin' : '', customWpContent && customWpContent.checked ? 'wp-content' : '', customWpIncludes && customWpIncludes.checked ? 'wp-includes' : ''].filter(Boolean).join('_');
	}

	function clearCustomSelection() {
		[customPlugins, customThemes, customUploads, customWpAdmin, customWpContent, customWpIncludes].forEach(function (checkbox) {
			if (checkbox) { checkbox.checked = false; }
		});
	}

	// Start with an empty selection, even if the browser restores form state.
	clearCustomSelection();
	if (databaseScanCheckbox) { databaseScanCheckbox.checked = false; }

	function setButtonsDisabled(disabled) {
		Array.prototype.forEach.call(startButtons, function (button) {
			button.disabled = disabled;
		});
		if (databaseScanCheckbox) {
			databaseScanCheckbox.disabled = disabled;
		}
		if (customPlugins) { customPlugins.disabled = disabled; }
		if (customThemes) { customThemes.disabled = disabled; }
		if (customUploads) { customUploads.disabled = disabled; }
		if (customWpAdmin) { customWpAdmin.disabled = disabled; }
		if (customWpContent) { customWpContent.disabled = disabled; }
		if (customWpIncludes) { customWpIncludes.disabled = disabled; }
	}

	function restoreStartButton() {
		if (activeStartButton && activeStartButtonText) {
			activeStartButton.textContent = activeStartButtonText;
		}
		activeStartButton = null;
		activeStartButtonText = '';
	}

	function setBusy(isBusy) {
		if (!progressBox) {
			return;
		}
		if (isBusy) {
			progressBox.setAttribute('aria-busy', 'true');
		} else {
			progressBox.removeAttribute('aria-busy');
		}
	}

	function updateStatus(status) {
		if (!progressBox) {
			return;
		}
		var progress = Math.max(0, Math.min(100, parseInt(status.progress || 0, 10)));
		progressBox.hidden = false;
		progressBox.removeAttribute('hidden');
		progressBox.setAttribute('data-scan-id', String(status.scan_id || scanId || 0));
		var track = progressBox.querySelector('.wpguard-progress-track');
		var bar = track ? track.querySelector('span') : null;
		if (track) {
			track.setAttribute('aria-valuenow', String(progress));
		}
		if (bar) {
			bar.style.width = progress + '%';
		}
		var percent = document.getElementById('wpguard-scanner-percent');
		var stage = document.getElementById('wpguard-scanner-stage');
		var scanType = document.getElementById('wpguard-scanner-type');
		var current = document.getElementById('wpguard-scanner-current-file');
		var counter = document.getElementById('wpguard-scanner-counter');
		var error = document.getElementById('wpguard-scanner-error');
		if (percent) { percent.textContent = progress + '%'; }
		if (stage) { stage.textContent = status.stage_label || status.stage || ''; }
		if (scanType) { scanType.textContent = status.type_label || ''; }
		if (current) { current.textContent = status.current_file || '—'; }
		if (counter) {
			if (status.stage === 'database' || status.type === 'database') {
				counter.textContent = String(status.database_rows_scanned || 0) + ' ' + config.messages.databaseRowsChecked + '; ' + String(status.database_findings_count || 0) + ' ' + config.messages.databaseFindings + '.';
			} else {
				counter.textContent = String(status.processed_files || 0) + ' / ' + String(status.total_files || 0) + ' ' + config.messages.filesChecked + '; ' + String(status.findings_count || 0) + ' ' + config.messages.findings + '.';
			}
		}
		var exclusionCounter = document.getElementById('wpguard-scanner-exclusion-counter');
		if (exclusionCounter) {
			exclusionCounter.hidden = !status.exclusions_enabled;
			exclusionCounter.textContent = String(status.files_skipped || 0) + ' ' + config.messages.filesSkipped + '; ' + String(status.directories_skipped || 0) + ' ' + config.messages.directoriesSkipped + '.';
		}
		if (error) { error.textContent = status.error || ''; }
		var lastStatus = document.getElementById('wpguard-scanner-last-status');
		var lastFiles = document.getElementById('wpguard-scanner-last-files');
		var lastFindings = document.getElementById('wpguard-scanner-last-findings');
		var lastCritical = document.getElementById('wpguard-scanner-last-critical');
		var lastOther = document.getElementById('wpguard-scanner-last-other');
		var lastDatabaseFindings = document.getElementById('wpguard-scanner-last-database-findings');
		if (lastStatus) { lastStatus.textContent = String(status.status_label || status.status || ''); }
		if (lastFiles) { lastFiles.textContent = String(status.processed_files || 0) + ' / ' + String(status.total_files || 0); }
		if (lastFindings) { lastFindings.textContent = String(status.findings_count || 0); }
		if (lastDatabaseFindings) { lastDatabaseFindings.textContent = String(status.database_findings_count || 0); }
		var counts = status.file_severity_counts || {};
		function count(level) { return Math.max(0, parseInt(counts[level], 10) || 0); }
		if (lastCritical) { lastCritical.textContent = String(count('critical') + count('high')); }
		if (lastOther) { lastOther.textContent = String(count('suspicious') + count('low') + count('informational')); }
		var currentId = parseInt(status.scan_id, 10) || 0;
		Array.prototype.forEach.call(document.querySelectorAll('[data-wpguard-latest-counts], [data-wpguard-selected-counts]'), function (group) {
			var selected = group.getAttribute('data-wpguard-selected-counts');
			if (selected !== null && parseInt(selected, 10) !== currentId) { return; }
			Array.prototype.forEach.call(group.querySelectorAll('[data-wpguard-severity]'), function (link) {
				var level = link.getAttribute('data-wpguard-severity');
				var value = link.querySelector('[data-wpguard-count]');
				if (value) { value.textContent = String(count(level)); }
				if (currentId > 0 && status.type !== 'database') {
					link.setAttribute('href', config.pageUrl + '&scan_id=' + encodeURIComponent(currentId) + '&severity=' + encodeURIComponent(level) + '&finding_status=open#wpguard-file-results');
					link.removeAttribute('aria-disabled');
				} else {
					link.removeAttribute('href');
					link.setAttribute('aria-disabled', 'true');
				}
			});
		});
	}


	function selectedFindingIds() {
		return Array.prototype.filter.call(findingCheckboxes, function (checkbox) {
			return checkbox.checked && !checkbox.disabled;
		}).map(function (checkbox) {
			return parseInt(checkbox.value || '0', 10);
		}).filter(function (id) {
			return id > 0;
		});
	}

	function setBulkControlsDisabled(disabled) {
		Array.prototype.forEach.call(findingCheckboxes, function (checkbox) {
			checkbox.disabled = disabled;
		});
		if (selectAll) {
			selectAll.disabled = disabled;
		}
		Array.prototype.forEach.call(bulkButtons, function (button) {
			button.disabled = disabled || selectedFindingIds().length === 0;
		});
	}

	function updateBulkSelection() {
		var selected = selectedFindingIds();
		if (bulkPanel) {
			bulkPanel.hidden = false;
			bulkPanel.removeAttribute('hidden');
		}
		if (selectedCount) {
			selectedCount.textContent = config.messages.selectedFiles + ' ' + String(selected.length) + '.';
		}
		if (selectAll) {
			var available = Array.prototype.filter.call(findingCheckboxes, function (checkbox) {
				return !checkbox.disabled;
			});
			selectAll.checked = available.length > 0 && selected.length === available.length;
			selectAll.indeterminate = selected.length > 0 && selected.length < available.length;
			selectAll.disabled = available.length === 0;
		}
		Array.prototype.forEach.call(bulkButtons, function (button) {
			button.disabled = selected.length === 0;
		});
		if (bulkResult && selected.length === 0) {
			bulkResult.textContent = config.messages.noSelection;
			bulkResult.classList.remove('wpguard-scanner-bulk-error');
		} else if (bulkResult) {
			bulkResult.textContent = '';
		}
	}

	if (selectAll) {
		selectAll.addEventListener('change', function () {
			Array.prototype.forEach.call(findingCheckboxes, function (checkbox) {
				if (!checkbox.disabled) {
					checkbox.checked = selectAll.checked;
				}
			});
			updateBulkSelection();
		});
	}

	Array.prototype.forEach.call(findingCheckboxes, function (checkbox) {
		checkbox.addEventListener('change', updateBulkSelection);
	});

	Array.prototype.forEach.call(bulkButtons, function (button) {
		button.addEventListener('click', function () {
			var ids = selectedFindingIds();
			var action = button.getAttribute('data-bulk-action') || '';
			if (!ids.length) {
				if (bulkResult) {
					bulkResult.textContent = config.messages.noSelection;
				}
				return;
			}
			var confirmation = action === 'quarantine' ? config.messages.bulkQuarantineConfirm : (action === 'ignore_hash' ? config.messages.bulkIgnoreConfirm : config.messages.bulkFalsePositiveConfirm);
			if (confirmation && !window.confirm(confirmation)) {
				return;
			}
			var password = '';
			if (action === 'quarantine') {
				password = window.prompt(config.messages.passwordPrompt);
				if (!password) {
					return;
				}
			}
			setBulkControlsDisabled(true);
			if (bulkResult) {
				bulkResult.textContent = config.messages.bulkProcessing;
				bulkResult.classList.remove('wpguard-scanner-bulk-error');
			}
			request('wpguard_scanner_bulk_action', {
				bulk_action: action,
				finding_ids: JSON.stringify(ids),
				password: password
			}).then(function (result) {
				var summary = config.messages.bulkComplete
					.replace('%1$d', String(result.succeeded_count || 0))
					.replace('%2$d', String(result.failed_count || 0));
				if (result.failed && result.failed.length) {
					summary += ' ' + result.failed.map(function (failure) {
						return '#' + String(failure.finding_id) + ': ' + String(failure.error || config.messages.requestFailed);
					}).join(' | ');
				}
				if (bulkResult) {
					bulkResult.textContent = summary;
					if (parseInt(result.failed_count || 0, 10) > 0) {
						bulkResult.classList.add('wpguard-scanner-bulk-error');
					}
				}
				window.setTimeout(function () {
					window.location.reload();
				}, parseInt(result.failed_count || 0, 10) > 0 ? 2200 : 700);
			}).catch(function (error) {
				setBulkControlsDisabled(false);
				if (bulkResult) {
					bulkResult.textContent = error.message;
					bulkResult.classList.add('wpguard-scanner-bulk-error');
				}
				updateBulkSelection();
			});
		});
	});

	updateBulkSelection();

	function showStartingState(button, type) {
		activeStartButton = button;
		activeStartButtonText = button.textContent;
		button.textContent = config.messages.starting;
		setButtonsDisabled(true);
		stopping = false;
		scanId = 0;
		setBusy(true);
		if (stopButton) {
			stopButton.disabled = true;
		}
		updateStatus({
			scan_id: 0,
			type: type,
			status: 'running',
			stage: 'starting',
			stage_label: config.messages.starting + ' (' + (type === 'database' ? config.messages.databaseScan : (type === 'full' ? config.messages.fullScan : (type === 'custom' ? config.messages.customScan : config.messages.quickScan))) + ')…',
			progress: 0,
			processed_files: 0,
			total_files: 0,
			findings_count: 0,
			critical_count: 0,
			high_count: 0,
			current_file: config.messages.waitingForServer,
			error: ''
		});
		if (progressBox && typeof progressBox.scrollIntoView === 'function') {
			progressBox.scrollIntoView({behavior: 'smooth', block: 'nearest'});
		}
	}

	function resetAfterError(message) {
		running = false;
		stopping = false;
		setBusy(false);
		setButtonsDisabled(false);
		restoreStartButton();
		if (stopButton) { stopButton.disabled = false; }
		var errorNode = document.getElementById('wpguard-scanner-error');
		if (errorNode) { errorNode.textContent = message || config.messages.requestFailed; }
	}

	function finish(status) {
		running = false;
		setBusy(false);
		setButtonsDisabled(false);
		restoreStartButton();
		if (stopButton) { stopButton.disabled = false; }
		window.setTimeout(function () {
			var completedId = String(status.scan_id || scanId);
			var params = new URLSearchParams(window.location.search);
			if (params.get('scan_id') === completedId) {
				window.location.reload();
			} else {
				window.location.href = config.pageUrl + '&scan_id=' + encodeURIComponent(completedId);
			}
		}, 500);
	}

	function navigateToFilter() {
		if (!pendingFilterUrl) { return false; }
		var url = pendingFilterUrl;
		pendingFilterUrl = '';
		running = false;
		window.location.href = url;
		return true;
	}

	// A manual scan resumes on the filtered page. Wait for the current batch
	// response before navigating, to avoid starting a second batch on reload.
	document.addEventListener('click', function (event) {
		var link = event.target.closest('.wpguard-scanner-count-link[href]');
		if (!link || !running || stopping || event.defaultPrevented || event.button !== 0 || event.ctrlKey || event.metaKey || event.shiftKey || event.altKey) { return; }
		event.preventDefault();
		pendingFilterUrl = link.href;
		if (!stepInFlight) { navigateToFilter(); }
	});

	function stepLoop() {
		if (!running || stopping || !scanId) {
			return;
		}
		stepInFlight = true;
		request('wpguard_scanner_step', {scan_id: scanId}).then(function (status) {
			stepInFlight = false;
			updateStatus(status);
			if (navigateToFilter()) { return; }
			if (status.status === 'running') {
				window.setTimeout(stepLoop, 200);
				return;
			}
			finish(status);
		}).catch(function (error) {
			/*
			 * A proxy timeout or polluted AJAX body can lose one response after the
			 * server has committed progress. Give the server a moment to finish, then
			 * retry status several times. If even status cannot be read, reload into
			 * recovery mode instead of leaving the scanner frozen.
			 */
			wait(900).then(function () {
				return recoverRunningScan(error, 0);
			}).catch(function () {
				reconnectByReload(error.message);
			});
		});
	}

	function continueRunningScan(status) {
		scanId = parseInt(status.scan_id || '0', 10);
		if (!scanId || status.status !== 'running') {
			throw new Error(config.messages.requestFailed);
		}
		running = true;
		stepInFlight = false;
		if (navigateToFilter()) { return; }
		try { window.sessionStorage.removeItem('wpguardScannerRecovering'); } catch (storageError) {}
		setBusy(true);
		updateStatus(status);
		if (stopButton) { stopButton.disabled = false; }
		restoreStartButton();
		window.requestAnimationFrame(function () {
			window.setTimeout(stepLoop, 80);
		});
	}

	function recoverRunningScan(originalError, attempt) {
		attempt = attempt || 0;
		return request('wpguard_scanner_status', {scan_id: 0}).then(function (status) {
			continueRunningScan(status);
			return status;
		}).catch(function () {
			if (attempt >= 8) {
				throw originalError;
			}
			return wait(Math.min(1500, 250 + (attempt * 200))).then(function () {
				return recoverRunningScan(originalError, attempt + 1);
			});
		});
	}

	function reconnectByReload(message) {
		running = false;
		stopping = false;
		setBusy(true);
		var errorNode = document.getElementById('wpguard-scanner-error');
		if (errorNode) {
			errorNode.textContent = message || config.messages.reconnecting;
		}
		var stage = document.getElementById('wpguard-scanner-stage');
		if (stage) {
			stage.textContent = config.messages.reconnecting;
		}
		try {
			window.sessionStorage.setItem('wpguardScannerRecovering', '1');
		} catch (storageError) {
			// Session storage is optional; continue with the reload fallback.
		}
		window.setTimeout(function () {
			window.location.href = config.pageUrl + '&scanner_recover=1&_=' + String(Date.now());
		}, 700);
	}

	Array.prototype.forEach.call(startButtons, function (button) {
		button.addEventListener('click', function (event) {
			event.preventDefault();
			var type = button.getAttribute('data-scan-type') || 'quick';
			if (type === 'full' && !window.confirm(config.messages.fullConfirm)) {
				return;
			}
			var customScope = '';
			if (type === 'custom') {
				customScope = selectedCustomScope();
				if (!customScope) {
					window.alert(config.messages.customSelection);
					return;
				}
			} else {
				clearCustomSelection();
			}
			showStartingState(button, type);
			request('wpguard_scanner_start', {scan_type: type, custom_scope: customScope, database_scan: type === 'database' || (databaseScanCheckbox && databaseScanCheckbox.checked) ? '1' : '0'}).then(function (status) {
				continueRunningScan(status);
			}).catch(function (error) {
				var existingScanId = error.wpguardData ? parseInt(error.wpguardData.scan_id || '0', 10) : 0;
				if (existingScanId > 0) {
					request('wpguard_scanner_status', {scan_id: existingScanId}).then(function (status) {
						continueRunningScan(status);
					}).catch(function () {
						recoverRunningScan(error).catch(function () {
							reconnectByReload(config.messages.responseLost);
						});
					});
					return;
				}
				recoverRunningScan(error).catch(function () {
					reconnectByReload(config.messages.responseLost);
				});
			});
		});
	});

	if (stopButton) {
		stopButton.addEventListener('click', function () {
			if (!scanId || !window.confirm(config.messages.stopConfirm)) {
				return;
			}
			stopping = true;
			stopButton.disabled = true;
			request('wpguard_scanner_stop', {scan_id: scanId}).then(function (status) {
				updateStatus(status);
				running = false;
				setBusy(false);
				setButtonsDisabled(false);
				restoreStartButton();
				window.setTimeout(function () { window.location.reload(); }, 400);
			}).catch(function (error) {
				stopping = false;
				stopButton.disabled = false;
				window.alert(error.message);
			});
		});
	}

	document.addEventListener('click', function (event) {
		var ignore = event.target.closest('.wpguard-scanner-ignore');
		if (ignore) {
			if (!window.confirm(config.messages.ignoreConfirm)) { return; }
			ignore.disabled = true;
			request('wpguard_scanner_ignore', {finding_id: ignore.getAttribute('data-finding-id')}).then(function () {
				window.location.reload();
			}).catch(function (error) {
				ignore.disabled = false;
				window.alert(error.message);
			});
			return;
		}

		var quarantine = event.target.closest('.wpguard-scanner-quarantine');
		if (quarantine) {
			if (!window.confirm(config.messages.quarantineConfirm)) { return; }
			var password = window.prompt(config.messages.passwordPrompt);
			if (!password) { return; }
			quarantine.disabled = true;
			request('wpguard_scanner_quarantine', {finding_id: quarantine.getAttribute('data-finding-id'), password: password}).then(function () {
				window.location.reload();
			}).catch(function (error) {
				quarantine.disabled = false;
				window.alert(error.message);
			});
			return;
		}

		var restore = event.target.closest('.wpguard-scanner-restore');
		if (restore) {
			if (!window.confirm(config.messages.restoreConfirm)) { return; }
			var restorePassword = window.prompt(config.messages.passwordPrompt);
			if (!restorePassword) { return; }
			restore.disabled = true;
			request('wpguard_scanner_restore', {quarantine_id: restore.getAttribute('data-quarantine-id'), password: restorePassword}).then(function () {
				window.location.reload();
			}).catch(function (error) {
				restore.disabled = false;
				window.alert(error.message);
			});
		}
	});

	if (progressBox && !progressBox.hidden && scanId > 0) {
		running = true;
		try { window.sessionStorage.removeItem('wpguardScannerRecovering'); } catch (storageError) {}
		setBusy(true);
		setButtonsDisabled(true);
		if (stopButton) { stopButton.disabled = false; }
		window.requestAnimationFrame(function () {
			window.setTimeout(stepLoop, 80);
		});
	}
}());
