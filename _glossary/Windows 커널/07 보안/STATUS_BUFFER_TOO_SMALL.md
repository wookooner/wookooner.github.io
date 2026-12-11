---
title: "STATUS_BUFFER_TOO_SMALL"
ko: "출력 버퍼 크기 부족"
kind: "constant"
aliases: []
summary: "요청한 결과를 담기에는 제공된 버퍼가 작음을 나타내는 NTSTATUS 값이다."
defined_in: "NTSTATUS 반환 코드"
related: ["[[NTSTATUS]]"]
status: "draft"
---

## 어떻게 쓰이나

요청한 결과를 담기에는 제공된 버퍼가 작음을 나타내는 NTSTATUS 값이다.

## 헷갈리는 점

필요 크기를 어디로 돌려주는지는 호출한 인터페이스의 계약을 확인한다.

## 확인 방법

수집 문헌 043번(「Exploiting KsecDD through Server Silos」)에서 이 용례를 확인할 수 있다. 배경: [Windows 데이터 형식](https://learn.microsoft.com/en-us/windows/win32/winprog/windows-data-types).
