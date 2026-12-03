# Preview the documentation site

This folder is the single source for the METIS guide. It is published in two places: the [GitHub Wiki](https://github.com/dead42/METIS/wiki) and the [GitHub Pages site](https://dead42.github.io/METIS-docs/). Neither updates automatically, so republish both after changing a page here.

To view the full site layout locally, use Ruby (3.2 or newer) and Bundler. Your Ruby installation needs development tools to build native gems; on Windows, use RubyInstaller with Devkit.

```sh
cd docs
bundle install
bundle exec jekyll serve --host 127.0.0.1
```

Open `http://127.0.0.1:4000`. The preview stays on your computer and does not start METIS or use its database.
