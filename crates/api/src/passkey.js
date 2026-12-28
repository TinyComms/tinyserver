(function () {
  'use strict';

  var root = document.querySelector('main');
  var mode = root.getAttribute('data-mode');
  var state = root.getAttribute('data-state') || '';
  var statusLine = document.getElementById('status');
  var busy = false;
  var cont = '';
  var token = '';
  var canPasskey = !!(window.PublicKeyCredential && navigator.credentials);

  function $(id) {
    return document.getElementById(id);
  }

  function say(text, bad) {
    statusLine.textContent = text;
    statusLine.className = bad ? 'alert' : 'note';
  }

  function buttons(disabled) {
    var all = root.querySelectorAll('button');
    for (var i = 0; i < all.length; i++) {
      var id = all[i].id;
      if (id === 'go' || id === 'copy-codes' || id === 'download-codes') {
        continue;
      }
      all[i].disabled = disabled || (!canPasskey && all[i].hasAttribute('data-passkey'));
    }
  }

  function fromB64(text) {
    var s = text.replace(/-/g, '+').replace(/_/g, '/');
    while (s.length % 4) {
      s += '=';
    }
    var raw = atob(s);
    var bytes = new Uint8Array(raw.length);
    for (var i = 0; i < raw.length; i++) {
      bytes[i] = raw.charCodeAt(i);
    }
    return bytes.buffer;
  }

  function toB64(buffer) {
    var bytes = new Uint8Array(buffer);
    var raw = '';
    for (var i = 0; i < bytes.length; i++) {
      raw += String.fromCharCode(bytes[i]);
    }
    return btoa(raw).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  }

  var problems = {
    expired: 'This sign-in expired. Start again from Tiny.',
    invalid: 'That did not work. Try again.',
    invalid_code: 'That recovery code is not valid, or it was already used.',
    invalid_link: 'This link is not valid any more. Ask whoever runs this server for a new one.',
    no_invite: 'This sign-in has no invite, so a new account cannot be made.',
    invite_unusable: 'The invite was used up, has expired, or was withdrawn.',
    credential_taken: 'That passkey is already registered here.',
    banned: 'This account is not allowed in.',
    flagged: 'This passkey was turned off because it looked copied. Use a recovery code.',
    slow_down: 'Too many tries. Wait a minute and try again.',
    too_many_tries: 'Too many tries for that username. Wait 15 minutes, or use another way in.',
    wrong_password: 'Wrong username or password.',
    bad_username: 'A username is 3 to 32 letters, numbers, dots, dashes or underscores.',
    username_taken: 'Someone here already has that username. Pick another.',
    // The page checks these itself, so the server only says so when they changed since.
    password_length: 'This server changed its password rules. Reload this page to see them.',
    password_complexity: 'This server changed its password rules. Reload this page to see them.',
    password_has_username: 'Your password contains your username. Pick another password.',
    passwords_off: 'This server does not take passwords any more. Go back to Tiny and start again.',
    offline: 'The server could not be reached. Try again.',
    busy: 'The server is busy. Try again in a moment.',
    passkeys_off: 'This server does not take passkeys any more. Go back to Tiny and start again.',
    read_only: 'This server is read-only right now, so nobody can join. Try again later.'
  };

  function fail(error) {
    busy = false;
    buttons(false);
    if (error && error.error) {
      say(problems[error.error] || 'Something went wrong. Try again.', true);
    } else if (error && (error.name === 'NotAllowedError' || error.name === 'AbortError')) {
      say('Cancelled. Try again when you are ready.', true);
    } else if (error && error.name === 'InvalidStateError') {
      say('This device already has a passkey for this account.', true);
    } else {
      say('This browser could not use a passkey. Try another browser or device.', true);
    }
  }

  function run(message, work) {
    if (busy) {
      return;
    }
    busy = true;
    buttons(true);
    say(message, false);
    var started;
    try {
      started = work();
    } catch (error) {
      fail(error);
      return;
    }
    started.catch(fail);
  }

  function post(path, body) {
    return fetch(path, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(body),
      credentials: 'omit',
      cache: 'no-store'
    }).catch(function () {
      throw { error: 'offline' };
    }).then(function (response) {
      return response.json().catch(function () {
        throw { error: 'unavailable' };
      }).then(function (json) {
        if (!response.ok) {
          throw json;
        }
        return json;
      });
    });
  }

  function create(options) {
    var key = options.publicKey;
    key.challenge = fromB64(key.challenge);
    key.user.id = fromB64(key.user.id);
    (key.excludeCredentials || []).forEach(function (entry) {
      entry.id = fromB64(entry.id);
    });
    return navigator.credentials.create(options);
  }

  function get(options) {
    var key = options.publicKey;
    key.challenge = fromB64(key.challenge);
    (key.allowCredentials || []).forEach(function (entry) {
      entry.id = fromB64(entry.id);
    });
    return navigator.credentials.get(options);
  }

  function made(credential) {
    return {
      id: credential.id,
      rawId: toB64(credential.rawId),
      type: credential.type,
      extensions: credential.getClientExtensionResults(),
      response: {
        attestationObject: toB64(credential.response.attestationObject),
        clientDataJSON: toB64(credential.response.clientDataJSON)
      }
    };
  }

  function asserted(credential) {
    var response = credential.response;
    return {
      id: credential.id,
      rawId: toB64(credential.rawId),
      type: credential.type,
      extensions: credential.getClientExtensionResults(),
      response: {
        authenticatorData: toB64(response.authenticatorData),
        clientDataJSON: toB64(response.clientDataJSON),
        signature: toB64(response.signature),
        userHandle: response.userHandle ? toB64(response.userHandle) : null
      }
    };
  }

  // The recovery codes, or a notice, and the way on. Nothing here is built from server text
  // except through textContent.
  function showCodes(intro, codes, onGo) {
    $('form').hidden = true;
    if ($('reset')) {
      $('reset').hidden = true;
    }
    $('codes').hidden = false;
    $('codes-intro').textContent = intro;
    var hasCodes = codes && codes.length > 0;
    $('codelist').hidden = !hasCodes;
    var actions = $('codes-actions');
    if (actions) {
      actions.hidden = !hasCodes;
    }
    $('codes-ack').hidden = !hasCodes;
    var text = hasCodes ? codes.join('\n') : '';
    if (hasCodes) {
      $('codelist').textContent = text;
    }
    var copy = $('copy-codes');
    if (copy) {
      copy.textContent = 'Copy codes';
      copy.disabled = !hasCodes;
      copy.onclick = function () {
        if (!hasCodes || !navigator.clipboard || !navigator.clipboard.writeText) {
          say('Select the codes above and copy them.', false);
          return;
        }
        navigator.clipboard.writeText(text + '\n').then(function () {
          copy.textContent = 'Copied';
          setTimeout(function () {
            copy.textContent = 'Copy codes';
          }, 2000);
        }).catch(function () {
          say('Select the codes above and copy them.', false);
        });
      };
    }
    var download = $('download-codes');
    if (download) {
      download.disabled = !hasCodes;
      download.onclick = function () {
        if (!hasCodes) {
          return;
        }
        var server = ($('server-name') && $('server-name').textContent || 'tinyserver').trim();
        var body = server + ' recovery codes\nEach code works once.\n\n' + text + '\n';
        var blob = new Blob([body], { type: 'text/plain;charset=utf-8' });
        var url = URL.createObjectURL(blob);
        var link = document.createElement('a');
        link.href = url;
        link.download = 'tinyserver-recovery-codes.txt';
        document.body.appendChild(link);
        link.click();
        link.remove();
        setTimeout(function () {
          URL.revokeObjectURL(url);
        }, 1000);
      };
    }
    var go = $('go');
    go.disabled = hasCodes;
    var saved = $('saved');
    saved.checked = false;
    saved.onchange = function () {
      go.disabled = !saved.checked;
    };
    go.onclick = function () {
      go.disabled = true;
      onGo();
    };
    say('', false);
    busy = false;
  }

  function leave(path) {
    run('Going back to Tiny…', function () {
      return post(path, { state: state, cont: cont }).then(function (result) {
        location.assign(result.redirect);
      });
    });
  }

  function signIn() {
    run('Waiting for your passkey…', function () {
      return post('/v1/auth/passkey/login/begin', { state: state }).then(function (begun) {
        return get(begun.options).then(function (credential) {
          return post('/v1/auth/passkey/login/finish', {
            state: state,
            cid: begun.cid,
            credential: asserted(credential)
          });
        });
      }).then(function (result) {
        say('Signed in. Going back to Tiny…', false);
        location.assign(result.redirect);
      });
    });
  }

  // The server's own rules, which it wrote on the form (password.rs checks the same ones).
  function meets(password, form) {
    function lacks(rule, pattern) {
      return form.hasAttribute(rule) && !pattern.test(password);
    }
    return Array.from(password).length >= Number(form.getAttribute('data-min')) &&
      !lacks('data-mixed-case', /\p{Lowercase}/u) && !lacks('data-mixed-case', /\p{Uppercase}/u) &&
      !lacks('data-number', /\p{N}/u) && !lacks('data-symbol', /[^\p{Alphabetic}\p{N}]/u);
  }

  // What a form holds, or null once the person was told what to fix. The password is put in one
  // Unicode form, so an accent typed on another system is the same password.
  function typed(id, choosing) {
    var username = $(id + '-username').value.trim().toLowerCase();
    var password = $(id + '-password').value.normalize('NFKC');
    var problem = '';
    if (!username || !password) {
      problem = 'Type a username and a password.';
    } else if (choosing && !/^[a-z0-9._-]{3,32}$/.test(username)) {
      problem = problems.bad_username;
    } else if (choosing && !meets(password, $(id))) {
      problem = 'Your password needs ' + $(id).getAttribute('data-needs') + '.';
    }
    if (problem) {
      say(problem, true);
      return null;
    }
    return { username: username, password: password };
  }

  // A form that this page's script sends, so Enter and password managers work as they do on any
  // sign-in form.
  function bindForm(id, handler) {
    var form = $(id);
    if (!form) {
      return;
    }
    form.addEventListener('submit', function (event) {
      event.preventDefault();
      handler();
    });
    $(id + '-show').addEventListener('change', function () {
      $(id + '-password').type = this.checked ? 'text' : 'password';
    });
  }

  function toCodes(intro) {
    return function (result) {
      cont = result.cont;
      showCodes(intro, result.codes, function () {
        leave('/v1/auth/passkey/continue');
      });
    };
  }

  function passwordSignIn() {
    var given = typed('password-login', false);
    if (!given) {
      return;
    }
    run('Signing in…', function () {
      return post('/v1/auth/password/login', {
        state: state,
        username: given.username,
        password: given.password
      }).then(function (result) {
        say('Signed in. Going back to Tiny…', false);
        location.assign(result.redirect);
      });
    });
  }

  function yourName() {
    var name = $('name').value.trim();
    if (!name) {
      say('Choose the name other people will see.', true);
      $('name').focus();
    }
    return name;
  }

  function passwordSignUp() {
    var name = yourName();
    var given = name && typed('password-signup', true);
    if (!given) {
      return;
    }
    run('Making your account…', function () {
      return post('/v1/auth/password/signup', {
        state: state,
        display_name: name,
        username: given.username,
        password: given.password
      }).then(toCodes('Your account is ready. Save these recovery codes somewhere safe, such as a password manager.'));
    });
  }

  function signUp() {
    var name = yourName();
    if (!name) {
      return;
    }
    run('Waiting for your passkey…', function () {
      return post('/v1/auth/passkey/signup/begin', { state: state, display_name: name }).then(function (begun) {
        return create(begun.options).then(function (credential) {
          return post('/v1/auth/passkey/signup/finish', {
            state: state,
            cid: begun.cid,
            credential: made(credential)
          });
        });
      }).then(toCodes('Your account is ready. Save these recovery codes somewhere safe, such as a password manager.'));
    });
  }

  function codeUsed(what) {
    return function (result) {
      var left = result.codes_left;
      toCodes(what + ' and that code is used up. You have ' + left + ' recovery code' + (left === 1 ? '' : 's') + ' left. Make a fresh set in Tiny when you can.')({ cont: result.cont, codes: [] });
    };
  }

  // Someone who has a username keeps it unless they type another.
  function known(id, username) {
    var field = $(id + '-username');
    if (field && username) {
      field.value = username;
    }
  }

  function recover() {
    var code = $('code').value.trim();
    if (!code) {
      say('Type a recovery code.', true);
      return;
    }
    if (!$('reset')) {
      recoverPasskey();
      return;
    }
    run('Checking the code…', function () {
      return post('/v1/auth/password/recover/peek', { state: state, code: code }).then(function (who) {
        $('reset-who').textContent = 'That code works. Choose how ' + who.name + ' signs in from now on.';
        known('recovery', who.username);
        $('form').hidden = true;
        $('reset').hidden = false;
        busy = false;
        buttons(false);
        say('', false);
      });
    });
  }

  function recoverPassword() {
    var given = typed('recovery', true);
    if (!given) {
      return;
    }
    run('Saving your password…', function () {
      return post('/v1/auth/password/recover', {
        state: state,
        code: $('code').value.trim(),
        username: given.username,
        password: given.password
      }).then(codeUsed('Your new password is saved'));
    });
  }

  function recoverPasskey() {
    var code = $('code').value.trim();
    run('Checking the code…', function () {
      return post('/v1/auth/passkey/recover/begin', { state: state, code: code }).then(function (begun) {
        say('Waiting for your new passkey…', false);
        return create(begun.options).then(function (credential) {
          return post('/v1/auth/passkey/recover/finish', {
            state: state,
            cid: begun.cid,
            code: code,
            credential: made(credential)
          });
        });
      }).then(codeUsed('Your new passkey is made'));
    });
  }

  function claimed(what) {
    return function (result) {
      token = '';
      var hasCodes = result.codes && result.codes.length > 0;
      var finish = function () {
        $('codes').hidden = true;
        $('old-codes').hidden = hasCodes;
        $('done').hidden = false;
        say('', false);
      };
      if (hasCodes) {
        showCodes(what + ' Save these recovery codes somewhere safe, such as a password manager.', result.codes, finish);
      } else {
        $('form').hidden = true;
        finish();
        busy = false;
      }
    };
  }

  function claimPassword() {
    var given = typed('claim', true);
    if (!given) {
      return;
    }
    run('Saving your password…', function () {
      return post('/v1/auth/password/claim', {
        token: token,
        username: given.username,
        password: given.password
      }).then(claimed('Your password is saved.'));
    });
  }

  function claim() {
    run('Waiting for your passkey…', function () {
      return post('/v1/auth/passkey/claim/begin', { token: token }).then(function (begun) {
        return create(begun.options).then(function (credential) {
          return post('/v1/auth/passkey/claim/finish', {
            token: token,
            cid: begun.cid,
            credential: made(credential)
          });
        });
      }).then(claimed('Your passkey is ready.'));
    });
  }

  function finishUpgrade() {
    run('Going back to Tiny…', function () {
      return post('/v1/auth/passkey/upgrade/continue', { state: state }).then(function (result) {
        location.assign(result.redirect);
      });
    });
  }

  function upgrade() {
    run('Waiting for your passkey…', function () {
      return post('/v1/auth/passkey/upgrade/begin', { state: state }).then(function (begun) {
        return create(begun.options).then(function (credential) {
          return post('/v1/auth/passkey/upgrade/finish', {
            state: state,
            cid: begun.cid,
            credential: made(credential)
          });
        });
      }).then(function (result) {
        if (result.codes && result.codes.length > 0) {
          showCodes('Your passkey is ready. Save these recovery codes somewhere safe, such as a password manager.', result.codes, finishUpgrade);
        } else {
          busy = false;
          finishUpgrade();
        }
      });
    });
  }

  function bind(id, handler) {
    var element = $(id);
    if (element) {
      element.addEventListener('click', handler);
    }
  }

  function swap(from, to) {
    $(from).hidden = true;
    $(to).hidden = false;
    say('', false);
  }

  function bindEnter(id, handler) {
    var element = $(id);
    if (element) {
      element.addEventListener('keydown', function (event) {
        if (event.key === 'Enter') {
          event.preventDefault();
          handler();
        }
      });
    }
  }

  if (mode === 'upgrade') {
    bind('upgrade-skip', finishUpgrade);
  }

  // Only the passkey buttons go: a password or a skip still works.
  if (!canPasskey && root.querySelector('[data-passkey]')) {
    buttons(false);
    say(root.querySelector('form')
      ? 'This browser cannot use passkeys. Use a username and password, or try another browser.'
      : 'This browser cannot use passkeys. Try another browser or device.', true);
  }

  if (mode === 'signin') {
    bind('login', signIn);
    bind('signup', signUp);
    bind('recover', recover);
    bind('recovery-passkey', recoverPasskey);
    bindForm('password-login', passwordSignIn);
    bindForm('password-signup', passwordSignUp);
    bindForm('recovery', recoverPassword);
    // Enter makes the account the way there is only one of, and otherwise waits for a choice.
    if (!$('password-signup')) {
      bindEnter('name', canPasskey ? signUp : function () {});
    } else if (!$('signup')) {
      bindEnter('name', passwordSignUp);
    }
    bindEnter('code', $('recover').disabled ? function () {} : recover);
    bind('have', function () {
      swap('new', 'known');
    });
    bind('havent', function () {
      swap('known', 'new');
    });
  } else if (mode === 'upgrade') {
    bind('upgrade', upgrade);
  } else if (mode === 'claim') {
    // The token is in the address after the #, which the browser never sends anywhere. Read it
    // and take it out of the address bar and history.
    token = location.hash.slice(1);
    if (window.history && history.replaceState) {
      history.replaceState(null, '', location.pathname);
    }
    bind('claim-passkey', claim);
    bindForm('claim', claimPassword);
    if (!token) {
      $('who').textContent = problems.invalid_link;
    } else {
      post('/v1/auth/passkey/claim/peek', { token: token }).then(function (who) {
        $('who').textContent = $('claim')
          ? 'Choose how ' + who.name + ' signs in from now on.'
          : 'This makes a passkey for ' + who.name + '.';
        known('claim', who.username);
        $('server-name').textContent = who.server;
        var mark = $('server-icon');
        if (who.icon) {
          var img = document.createElement('img');
          img.className = 'mark';
          img.id = 'server-icon';
          img.alt = '';
          img.src = who.icon;
          mark.replaceWith(img);
        } else {
          mark.textContent = (who.server.match(/[A-Za-z0-9]/) || ['T'])[0].toUpperCase();
        }
        $('ways').hidden = false;
      }).catch(function (error) {
        $('who').textContent = problems[error && error.error] || problems.invalid_link;
      });
    }
  }
}());
