---
title: "TOCTOU"
ko: "검사 시점과 사용 시점의 불일치"
kind: "bugclass"
aliases: ["Time-of-check to time-of-use"]
summary: "상태를 검사한 후 실제 사용하기 전에 그 상태가 변할 수 있어 검사 결과가 더 이상 유효하지 않은 문제다."
defined_in: "메모리 수명·동시성"
related: ["[[Reference count]]"]
status: "draft"
---

## 어떻게 쓰이나

상태를 검사한 후 실제 사용하기 전에 그 상태가 변할 수 있어 검사 결과가 더 이상 유효하지 않은 문제다.

## 헷갈리는 점

같은 위치에서 데이터를 두 번 읽는 double fetch는 관련 사례일 수 있지만 두 개념의 범위가 같지는 않다.

## 확인 방법

[Driver security checklist - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/driversecurity/driver-security-checklist)에서 `TOCTOU` 표기를 확인한다.
