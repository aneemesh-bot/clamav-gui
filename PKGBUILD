# Maintainer: Aneemesh Vidyarthi <aneemesh.vidyarthi@gmail.com>
pkgname=clamav-gui
pkgver=0.1.0
pkgrel=1
pkgdesc="A graphical frontend for ClamAV antivirus on Linux"
arch=('x86_64')
url="https://github.com/clamtalos/clamav-gui"
license=('GPL-2.0-only')
depends=('clamav' 'gtk4' 'libadwaita' 'polkit')
makedepends=('rust')
install="clamav-gui.install"
options=(strip !debug)
source=("$pkgname-$pkgver.tar.gz::$url/archive/v$pkgver.tar.gz")
sha256sums=('SKIP')

prepare() {
    cd "$pkgname-$pkgver"
    export RUSTUP_TOOLCHAIN=stable
    cargo fetch --locked --target "$(rustc -vV | sed -n 's|host: ||p')"
}

build() {
    cd "$pkgname-$pkgver"
    export RUSTUP_TOOLCHAIN=stable
    cargo build --release --locked
}

package() {
    cd "$pkgname-$pkgver"

    # User-facing GUI binary
    install -Dm755 target/release/clamav-gui \
        "$pkgdir/usr/bin/clamav-gui"

    # Privileged daemon binary (not user-facing, not on PATH)
    install -Dm755 target/release/clamav-gui-daemon \
        "$pkgdir/usr/lib/clamav-gui/clamav-gui-daemon"

    # systemd unit
    install -Dm644 data/clamav-gui-daemon.service \
        "$pkgdir/usr/lib/systemd/system/clamav-gui-daemon.service"

    # D-Bus activation + system bus policy
    install -Dm644 data/org.clamtalos.ClamAvOrchestrator.service \
        "$pkgdir/usr/share/dbus-1/system-services/org.clamtalos.ClamAvOrchestrator.service"
    install -Dm644 data/org.clamtalos.ClamAvOrchestrator.conf \
        "$pkgdir/usr/share/dbus-1/system.d/org.clamtalos.ClamAvOrchestrator.conf"

    # Polkit policy
    install -Dm644 data/org.clamtalos.clamav-gui.policy \
        "$pkgdir/usr/share/polkit-1/actions/org.clamtalos.clamav-gui.policy"

    # Desktop entry
    install -Dm644 data/org.clamtalos.clamav-gui.desktop \
        "$pkgdir/usr/share/applications/org.clamtalos.clamav-gui.desktop"
}
