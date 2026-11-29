# Browser assets

These are the browser distributions of the versions already used by HomeNetMon. The app serves them from the local host so that the monitoring interface works during an internet outage. Versioned directory names allow the immutable static asset cache to keep different versions separate.

| npm package | Version | Distribution |
| --- | --- | --- |
| `bootstrap` | 5.3.0 | `dist/css/bootstrap.min.css` and `dist/js/bootstrap.bundle.min.js` |
| `bootstrap-icons` | 1.10.0 | `font/bootstrap-icons.css` and its WOFF/WOFF2 files |
| `socket.io-client` | 4.7.2 | `dist/socket.io.min.js` |
| `chart.js` | 4.4.1 | `dist/chart.umd.js` |
| `d3` | 7.9.0 | `dist/d3.min.js` |

Each directory contains the package license. The source-map comments were removed because the maps are absent from the distribution served by HomeNetMon. Preserve the versions and their licenses when updating the files.
