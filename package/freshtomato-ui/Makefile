include $(TOPDIR)/rules.mk

PKG_NAME:=freshtomato-ui
PKG_VERSION:=0.1.0
PKG_RELEASE:=1
PKG_LICENSE:=GPL-3.0-only

include $(INCLUDE_DIR)/package.mk

define Package/freshtomato-ui
  PKGARCH:=all
  SECTION:=admin
  CATEGORY:=Administration
  TITLE:=FreshTomato GUI compatibility port for OpenWrt
  # Conditional dependencies: the UI degrades gracefully when a service package
  # is not selected, so a missing feed entry must not break the build.
  DEPENDS:=+python3 +python3-ctypes +openssl-util +ca-bundle +uci +ubus \
	+PACKAGE_ddns-scripts:ddns-scripts +PACKAGE_ddns-scripts-services:ddns-scripts-services \
	+PACKAGE_miniupnpd-iptables:miniupnpd-iptables \
	+PACKAGE_samba4-server:samba4-server \
	+PACKAGE_minidlna:minidlna \
	+PACKAGE_nfs-kernel-server:nfs-kernel-server \
endef

define Package/freshtomato-ui/conffiles
/etc/config/freshtomato
/etc/freshtomato/
endef

define Build/Prepare
	$(INSTALL_DIR) $(PKG_BUILD_DIR)
	test -s ./upstream-www/tomato.js
	test -s ./upstream-www/defaults.json
endef

define Build/Compile
endef

define Package/freshtomato-ui/install
	$(INSTALL_DIR) $(1)/usr/lib/freshtomato $(1)/usr/share/freshtomato/www
	$(INSTALL_DATA) ./files/*.py $(1)/usr/lib/freshtomato/
	$(INSTALL_DATA) ./files/port.js $(1)/usr/lib/freshtomato/
	$(INSTALL_DATA) ./files/zh-cn.js $(1)/usr/lib/freshtomato/
	$(INSTALL_DATA) ./files/adblock.sh.in $(1)/usr/lib/freshtomato/
	$(INSTALL_DATA) ./files/qos.sh.in $(1)/usr/lib/freshtomato/
	$(CP) ./upstream-www/. $(1)/usr/share/freshtomato/www/
	$(INSTALL_DATA) ./upstream.json $(1)/usr/share/freshtomato/
	$(INSTALL_DATA) ./upstream-license.md $(1)/usr/share/freshtomato/
	$(INSTALL_DIR) $(1)/etc/config $(1)/etc/init.d $(1)/etc/uci-defaults $(1)/etc/freshtomato
	$(INSTALL_CONF) ./files/freshtomato.config $(1)/etc/config/freshtomato
	$(INSTALL_BIN) ./files/freshtomato.init $(1)/etc/init.d/freshtomato
	$(INSTALL_BIN) ./files/90-freshtomato $(1)/etc/uci-defaults/90-freshtomato
endef

$(eval $(call BuildPackage,freshtomato-ui))
