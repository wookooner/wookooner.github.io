---
title: "ksecdd.sys"
ko: "커널 보안 지원 드라이버"
kind: "file"
aliases: []
summary: "커널 구성요소가 Windows 보안 지원 기능과 상호 작용하는 경로를 제공한다."
defined_in: "Windows 보안·가상화 구성요소"
related: ["[[VBS]]"]
status: "draft"
---

## 어떻게 쓰이나

커널 구성요소가 Windows 보안 지원 기능과 상호 작용하는 경로를 제공한다.

## 헷갈리는 점

코드 무결성 검증이나 파일 검사 전체를 담당하는 모듈로 단정하지 않는다.

## 확인 방법

수집 문헌 043번(「Exploiting KsecDD through Server Silos」)에서 이 용례를 확인할 수 있다. 배경: [관련 Microsoft 문서](https://learn.microsoft.com/en-us/windows-hardware/drivers/bringup/device-guard-and-credential-guard).
