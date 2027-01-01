# The .rpm carries the files of the .deb. scripts/build-rpm.sh passes their
# directory as payload and the version as deb_version.
Name:           lantenna
Version:        %{deb_version}
Release:        1
Summary:        Local network scanner with a Mac OS 8 interface
# Lantenna's own code has no published license yet; see the copyright file.
License:        LicenseRef-Lantenna AND LicenseRef-Bundled-Crates AND LicenseRef-Bundled-Frontend AND (MIT OR Apache-2.0)
URL:            https://github.com/L-K-M/Lantenna
# The scanner runs ping.
Requires:       iputils

%description
Lantenna scans the local network and lists the hosts it finds, with their
host names, MAC vendors, inferred device types and open ports, in a Mac OS 8
interface.

%install
mkdir -p %{buildroot}
cp -a %{payload}/. %{buildroot}/

%files
%dir /usr/lib/Lantenna
%dir /usr/lib/Lantenna/gstreamer-1.0
/usr/lib/Lantenna/gstreamer-1.0/libgsttauriasset.so
%{_bindir}/lantenna
%{_datadir}/applications/Lantenna.desktop
%{_datadir}/icons/hicolor/*/apps/lantenna.png
%dir %{_datadir}/doc/lantenna
%license %{_datadir}/doc/lantenna/copyright
%license %{_datadir}/doc/lantenna/Third-Party-Notices.txt
%license %{_datadir}/doc/lantenna/Rust-Licenses.html
