// Package platform isolates the handful of OS-specific primitives tunx needs
// (root check, detached child process, signalling, advisory file lock) so the
// rest of the code base builds, vets and tests on non-Linux hosts.
//
// tunx only deploys on Linux; the non-Unix implementations exist so the
// configuration, subscription and UI code can be developed and tested
// anywhere, and they fail closed instead of pretending to work.
package platform
