# Contributing

Thanks for your interest in wifi-scan!

## Bug reports and ideas: yes please

[Open an issue](https://github.com/have-you-tried-restarting/wifi-scan/issues/new/choose) and pick the form that fits.

**Scan results describe your home network.** Turn on *Hide private details* before taking a screenshot, and don't attach exported JSON or CSV files.

Found a security problem in the app? Please follow [SECURITY.md](SECURITY.md) instead of opening a public issue.

## Code changes

This project doesn't accept pull requests. It's a personal project, and changes come from the maintainer. An issue describing what you'd like is the best way to get it in. You're welcome to **fork it** under the [MIT licence](LICENSE).

## If you work on a fork

- The app itself uses Python's standard library only. pywebview is optional.
- Run `python -m unittest` before you share a change.
- `python tools/showcase.py --serve` opens the app with a made-up network, so you can work on the interface without scanning anything.
