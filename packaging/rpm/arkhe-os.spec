Name:           arkhe-os
Version:        0.1.0
Release:        1%{?dist}
Summary:        Deterministic Verified Operating System

License:        Apache-2.0 OR MIT
URL:            https://github.com/arkhe/os
Source0:        %{name}-%{version}.tar.gz

BuildRequires:  rust cargo systemd-rpm-macros
Requires:       bcachefs-tools nftables systemd

%description
Arkhe OS is a deterministic, AI-first operating system with zero-trust execution
and cryptographically verifiable state ledger.

%prep
%autosetup

%build
cargo build --release --workspace

%install
rm -rf %{buildroot}
mkdir -p %{buildroot}/usr/bin
mkdir -p %{buildroot}/usr/lib/systemd/system
mkdir -p %{buildroot}/etc/arkhe
mkdir -p %{buildroot}/var/lib/arkhe
mkdir -p %{buildroot}/usr/share/man/man1

cp target/release/arkhe-* %{buildroot}/usr/bin/ 2>/dev/null || true

%files
/usr/bin/arkhe-*
/usr/lib/systemd/system/
/etc/arkhe/
/var/lib/arkhe/
/usr/share/man/man1/

%changelog
* Mon Jan 01 2025 Arkhe OS Core Team <dev@arkhe.os> - 0.1.0-1
- Initial RPM release
