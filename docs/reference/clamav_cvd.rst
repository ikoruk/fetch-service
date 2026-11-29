ClamAV database inspector
=========================

The ``clamav.cvd`` inspector handles full ClamAV virus databases. It recognizes
GET requests to ``https://database.clamav.net`` for ``main.cvd``, ``daily.cvd``,
and ``bytecode.cvd``. Other hosts, mirrors, and filenames are not recognized.

The inspector verifies the archive's embedded signature with ClamAV's
``sigtool --info``.
It accepts files up to 512 MiB only when the verifier confirms the signature.
The session report records the database filename and version. This checks the
database archive, not whether it is the latest release, and does not scan other
downloads for malware.

The snap includes ``sigtool``. For non-snap installations, install the
``clamav`` package and make sure ``sigtool`` is on the service's ``PATH``.
The inspector does not approve files if the verifier is unavailable.

Incremental ``.cdiff`` updates, detached ``.sign`` files, and locally assembled
``.cld`` files are not recognized. This inspector alone is not a complete
proxy policy for every FreshClam update workflow.
