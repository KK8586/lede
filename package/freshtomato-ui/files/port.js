/* OpenWrt port: propagate errors without Tomato's native-form retry/fake Saved. */
(function () {
  'use strict';
  form.submit = function (target, ajax, url) {
    var fom = typeof target === 'string' ? E(target) : target;
    var destination = url || fom.getAttribute('action') || 'tomato.cgi';
    var mode = document.querySelector('meta[name="ft-port-mode"]');
    var powerOrSession = /^(logout\.asp|shutdown\.cgi)$/.test(destination) || (fom._reboot && fom._reboot.value === '1');
    if (mode && mode.content === 'readonly' && !powerOrSession) {
      alert('此页面后端尚未移植，不能应用配置。请查看移植状态。');
      return;
    }
    var values = new URLSearchParams();
    Array.prototype.forEach.call(fom.elements, function (field) {
      if (!field.name || field.disabled || /^f_/.test(field.name) || /^(button|submit|reset|file)$/.test(field.type)) return;
      if (/^(checkbox|radio)$/.test(field.type) && !field.checked) return;
      values.set(field.name, field.value);
    });
    values.set('_http_id', nvram.http_id);
    if (values.get('lan_ifname') === 'br0') values.set('lan_ifname', nvram.lan_ifname);
    for (var i = 1; i <= MAX_BRIDGE_ID; ++i) {
      if (!nvram['lan' + i + '_ifname'] && values.get('lan' + i + '_ifname') === '') {
        Array.from(values.keys()).forEach(function (key) {
          if (new RegExp('^(lan' + i + '_|dhcpd' + i + '_|dhcp' + i + '_lease$)').test(key)) values.delete(key);
        });
      }
    }
    if (location.pathname === '/basic-network.asp') {
      // These empty hidden fields are outputs of Tomato's Broadcom network setup.
      // OpenWrt netifd owns interface names and MAC state on this target.
      ['wan_ifname', 'wan_iface', 'wan_hwaddr'].forEach(function (key) { values.delete(key); });
      for (var wan = 2; wan <= MAXWAN_NUM; ++wan) {
        if (!nvram['wan' + wan + '_ifnameX'] && !values.get('wan' + wan + '_proto')) {
          Array.from(values.keys()).forEach(function (key) {
            if (key.indexOf('wan' + wan + '_') === 0) values.delete(key);
          });
        }
      }
      if (values.get('mwan_cktime') === '0' && values.get('mwan_ckdst') === ',') values.set('mwan_ckdst', '');
    }
    if (location.pathname === '/basic-time.asp') values.delete('tm_sel');
    if (/^javascript:/.test(destination)) destination = 'tomato.cgi';
    var button = E('save-button');
    if (button) button.disabled = true;
    fetch(destination, {method: 'POST', credentials: 'same-origin', body: values}).then(function (response) {
      return response.text().then(function (text) {
        if (!response.ok) throw new Error(text);
        if (response.redirected) { location.href = response.url; return; }
        if (response.headers.get('X-FT-Reboot') === '1') { location.href = '/reboot.asp'; return; }
        var msg = E('footer-msg');
        if (msg) { msg.textContent = text.replace(/^@msg:/, ''); msg.style.display = 'inline-block'; }
        if (values.get('_moveip') === '1' && values.get('lan_ipaddr')) {
          setTimeout(function () { location.href = 'https://' + values.get('lan_ipaddr') + '/'; }, 10000);
        }
      });
    }).catch(function (error) {
      alert(error.message || '保存失败，请刷新后重试。');
    }).finally(function () { if (button) button.disabled = false; });
  };
  // Tomato polls upnp.cgi for the active miniupnpd leases; this port exposes
  // the lease file read-only through /upnp.cgi.
  window.upnp = window.upnp || {};
  window.upnp.running = false;
  window.upnp.stop = function () { window.upnp.running = false; };
  window.upnp.start = function () {
    if (window.upnp.running) return;
    window.upnp.running = true;
    var poll = function () {
      if (!window.upnp.running) return;
      fetch('/upnp.cgi', {credentials: 'same-origin'}).then(function (response) {
        return response.ok ? response.text() : '';
      }).then(function (text) {
        try {
          var payload = decodeData(text, 's:mupnp_data').mupnp_data;
        } catch (error) {
          return;
        }
        if (typeof window.upnp.refresh === 'function') window.upnp.refresh(payload);
        window.mupnp_data = payload;
        if (typeof window.refresh === 'function' && location.pathname === '/forward-upnp.asp') window.refresh();
      }).catch(function () {}).then(function () {
        if (window.upnp.running) setTimeout(poll, 5000);
      });
    };
    poll();
  };
  // Physical NVRAM, CFE and board flash metrics do not exist on a PC.
  document.addEventListener('DOMContentLoaded', function () {
    if (location.pathname === '/basic-network.asp') {
      // Upstream writes inactive WANs through a shell helper before submitting.
      // This port validates the UCI form directly and has no NVRAM command.
      window.pre_submit = function () {};
    }
    var row = E('nvram_stat');
    if (row) row.style.display = 'none';
    if (location.pathname === '/status-overview.asp' && typeof window.show === 'function') {
      var originalShow = window.show;
      window.show = function () {
        originalShow();
        var unavailable = !sysinfo.totalram ? ['memory', 'cpu', 'cpupercent', 'uptime'] : [];
        if (!isFinite(parseFloat(sysinfo.cputemp))) unavailable.push('temps');
        unavailable.forEach(function (id) {
          var item = E(id);
          if (item && item.cells && item.cells[1]) item.cells[1].textContent = 'Not available';
        });
      };
    }
  });
}());
