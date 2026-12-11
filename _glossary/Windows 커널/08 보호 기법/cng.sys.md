---
title: "cng.sys"
ko: "커널 암호화 지원 모듈"
kind: "file"
aliases: []
summary: "Windows의 차세대 암호화 체계인 CNG의 커널 쪽 기능을 지원한다."
defined_in: "Windows 보안·가상화 구성요소"
related: ["[[VBS]]"]
status: "draft"
---

## 어떻게 쓰이나

Windows의 차세대 암호화 체계인 CNG의 커널 쪽 기능을 지원한다.

## 헷갈리는 점

이 파일 하나가 모든 사용자 모드 암호화 공급자와 동일한 것은 아니다.

## 확인 방법

수집 문헌 003번(「CVE-2020-17087: Windows pool buffer overflow in cng.sys IOCTL」)에서 이 용례를 확인할 수 있다. 배경: [관련 Microsoft 문서](https://learn.microsoft.com/en-us/windows-hardware/drivers/bringup/device-guard-and-credential-guard).
