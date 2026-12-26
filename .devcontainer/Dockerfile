FROM mcr.microsoft.com/devcontainers/python:1-3.12-bookworm
# The base image lists a Yarn package source whose signing key has expired, which makes
# "apt-get update" fail and stops Docker from installing. Verdict does not use Yarn.
RUN rm -f /etc/apt/sources.list.d/yarn*
