---
title: "MAXIMUM_ALLOWED"
ko: "허용 가능한 최대 권한 요청"
kind: "constant"
aliases: []
summary: "객체 열기 시 호출자에게 실제 허용되는 범위 안에서 최대 접근 권한을 요청한다."
defined_in: "Windows 접근 마스크"
related: ["[[ACCESS_MASK]]"]
status: "draft"
---

## 어떻게 쓰이나

객체 열기 시 호출자에게 실제 허용되는 범위 안에서 최대 접근 권한을 요청한다.

## 헷갈리는 점

무조건 모든 접근 권한을 부여하는 상수가 아니다.

## 확인 방법

수집 문헌 024번(「Thread and Process State Change」)에서 이 용례를 확인할 수 있다. 배경: [관련 Microsoft 문서](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/windows-kernel-mode-security-reference-monitor).
