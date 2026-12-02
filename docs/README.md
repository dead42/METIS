# Preview the private documentation site

The [guide](index.md) is readable directly in the private GitHub repository. To view the full site layout locally, use Ruby (3.2 or newer) and Bundler. Your Ruby installation needs development tools to build native gems; on Windows, use RubyInstaller with Devkit.

```sh
cd docs
bundle install
bundle exec jekyll serve --host 127.0.0.1
```

Open `http://127.0.0.1:4000`. The preview stays on your computer and does not start METIS or use its database. GitHub Pages is not enabled; do not publish the site to a public host without approval.
