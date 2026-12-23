# Contributing to SD-JWT for Dart

When contributing to this repository, please first discuss the change you wish to make by creating a new [GitHub issue](https://github.com/affinidi/affinidi-sdjwt-dart/issues/new).

## Requirements

- [Dart SDK 3.9.0 or higher](https://dart.dev/get-dart) to work on this repo (the published package supports Dart 3.6.0 and later)
- [pre-commit](https://pre-commit.com/#install)
- [gitleaks](https://github.com/gitleaks/gitleaks)
- [commitizen](https://github.com/commitizen-tools/commitizen)

> Before proceeding to commit, please make sure hooks are installed by running 'dart run hooks:setup'

## Building locally

To build and test the package locally, open a terminal and run:

```
dart pub get
dart test
```

## Code quality expectations

1. Ensure the pipeline checks are finished successfully.
2. Ensure the pull request doesn't contain redundant comments, debug prints, etc.
3. Ensure your code is covered with unit and integration tests.
4. Avoid adding comments to explain what code does, code should be self-explanatory and clean.
5. Avoid using variable names like `i` or abbreviations - names should be simple and unambiguous.
6. Follow the [Dart style guide](https://dart.dev/guides/language/effective-dart/style) for consistent code style.

## Code of Conduct

### Our Pledge

In the interest of fostering an open and welcoming environment, we as
contributors and maintainers pledge to make participation in our project and
our community a harassment-free experience for everyone, regardless of age, body
size, disability, ethnicity, gender identity and expression, level of experience,
nationality, personal appearance, race, religion, or sexual identity and
orientation.

### Our Standards

Examples of behavior that contributes to creating a positive environment
include:

- Using welcoming and inclusive language
- Being respectful of differing viewpoints and experiences
- Gracefully accepting constructive criticism
- Focusing on what is best for the community
- Showing empathy towards other community members
- Avoiding obvious comments about things like code styling and indentation.
  **If you see yourself wanting to do that more than once - open an issue to update the linter rules to address this concern once and for all. Code reviews should be about logic, not indenting or adding more newlines**

Examples of unacceptable behavior by participants include:

- The use of sexualized language or imagery and unwelcome sexual attention or
  advances
- Trolling, insulting/derogatory comments, and personal or political attacks
- Public or private harassment
- Publishing others' private information, such as a physical or electronic
  address, without explicit permission
- Other conduct which could reasonably be considered inappropriate in a
  professional setting
