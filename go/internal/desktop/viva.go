package desktop

import (
	"fmt"
	"strings"

	"github.com/vivaui/viva/app"
	"github.com/vivaui/viva/ui"

	"mypassword/internal/core"
)

type uiTheme = ui.Theme
type uiListState = ui.ListState
type uiAccordionState = ui.AccordionState
type appInvalidator = app.Invalidator

func uiLightTheme() uiTheme                 { return ui.LightTheme() }
func uiDarkTheme() uiTheme                  { return ui.DarkTheme() }
func newAccordion(n int) *ui.AccordionState { return ui.NewAccordionState(n) }

func (m *App) tr(en, zh string) string { return m.locale(en, zh) }

func (m *App) page(c ui.C) {
	m.checkAutoLock()
	switch m.screen {
	case screenLocate:
		m.locatePage(c)
	case screenInit:
		m.initPage(c)
	case screenUnlock:
		m.unlockPage(c)
	case screenEdit:
		m.editPage(c)
	case screenSettings:
		m.settingsPage(c)
	case screenPair:
		m.pairPage(c)
	default:
		m.mainPage(c)
	}
}

func (m *App) checkAutoLock() {
	if m.vault == nil {
		return
	}
	if m.screen != screenMain && m.screen != screenEdit && m.screen != screenSettings {
		return
	}
	if m.session.CheckLocked(int(m.autoLock)) {
		m.screen = screenUnlock
		m.items = nil
		m.itemList = nil
		m.password = ""
		m.errorText = ""
	}
}

func (m *App) title(c ui.C, title, subtitle string) {
	ui.Text(c, title).FontSize(26).Bold()
	if subtitle != "" {
		ui.Text(c, subtitle).Muted()
	}
}

func (m *App) errorLabel(c ui.C) {
	if m.errorText != "" {
		ui.Text(c, m.errorText).Color(c.Theme().Danger)
	}
	if m.infoText != "" {
		ui.Text(c, m.infoText).Color(c.Theme().Success)
	}
}

func (m *App) locatePage(c ui.C) {
	theme := c.Theme()
	ui.Column(c).Fill().Justify(ui.Center).Items(ui.Center).Children(func() {
		ui.Column(c).Width(600).Pad(28).Gap(14).Background(theme.Card).Radius(12).Border(1, theme.Border).Children(func() {
			m.title(c, appName, m.tr("Choose the vault file to open.", "选择要打开的密码库文件。"))
			ui.TextField(c, &m.path, m.tr("Vault path", "密码库路径"), m.tr("Absolute path to mypassword.db", "mypassword.db 的绝对路径")).Width(540)
			m.errorLabel(c)
			ui.Row(c).Gap(10).Children(func() {
				if ui.Button(c, m.tr("Open vault", "打开密码库")).Clicked() {
					if err := m.openVault(m.path); err != nil {
						m.errorText = err.Error()
					} else {
						_ = setVaultPath(m.path)
						m.infoText = ""
					}
				}
				if ui.Button(c, m.tr("Create new vault", "新建密码库")).Clicked() {
					if err := m.openVault(m.path); err != nil {
						m.errorText = err.Error()
					} else {
						_ = setVaultPath(m.path)
					}
				}
			})
			ui.Text(c, m.tr("A new file is created when it does not exist.", "文件不存在时会自动创建。")).Muted().FontSize(12)
		})
	})
}

func (m *App) initPage(c ui.C) {
	theme := c.Theme()
	ui.Column(c).Fill().Justify(ui.Center).Items(ui.Center).Children(func() {
		ui.Column(c).Width(460).Pad(28).Gap(14).Background(theme.Card).Radius(12).Border(1, theme.Border).Children(func() {
			m.title(c, m.tr("Create your vault", "创建密码库"), m.path)
			ui.Text(c, m.tr("Master password", "主密码")).Muted().FontSize(11)
			ui.TextField(c, &m.password, "", "").Secure().Width(400)
			ui.Text(c, m.tr("Confirm password", "确认主密码")).Muted().FontSize(11)
			ui.TextField(c, &m.password2, "", "").Secure().Width(400)
			ui.Text(c, fmt.Sprintf(m.tr("At least %d characters. It cannot be recovered.", "至少 %d 个字符，遗失后无法找回。"), core.PasswordMinLength)).Muted().FontSize(12)
			m.errorLabel(c)
			if ui.Button(c, m.tr("Create vault", "创建密码库")).Clicked() {
				m.initialize()
			}
		})
	})
}

func (m *App) unlockPage(c ui.C) {
	theme := c.Theme()
	ui.Column(c).Fill().Justify(ui.Center).Items(ui.Center).Children(func() {
		ui.Column(c).Width(440).Pad(28).Gap(14).Background(theme.Card).Radius(12).Border(1, theme.Border).Children(func() {
			m.title(c, appName, m.tr("Unlock with your master password.", "使用主密码解锁。"))
			ui.Text(c, m.tr("Master password", "主密码")).Muted().FontSize(11)
			ui.TextField(c, &m.password, "", "").Secure().Width(380)
			m.errorLabel(c)
			ui.Row(c).Gap(10).Children(func() {
				if ui.Button(c, m.tr("Unlock", "解锁")).Clicked() {
					m.unlock()
				}
				if ui.Button(c, m.tr("Change vault", "更换密码库")).Clicked() {
					m.screen = screenLocate
				}
			})
			ui.Text(c, m.path).Muted().FontSize(11)
		})
	})
}

func (m *App) mainPage(c ui.C) {
	theme := c.Theme()
	if m.items == nil {
		m.loadItems()
	}
	ui.Row(c).Fill().Children(func() {
		m.sidebar(c, theme)
		m.listPane(c, theme)
		m.detailPane(c, theme)
	})
}

func (m *App) sidebar(c ui.C, theme *uiTheme) {
	ui.Column(c).Width(210).FillHeight().Pad(16).Gap(6).Background(theme.Card).Border(1, theme.Border).Children(func() {
		ui.Text(c, appName).FontSize(19).Bold()
		ui.Text(c, m.tr("Local encrypted vault", "本地加密密码库")).Muted().FontSize(11)
		ui.Spacer(c).Height(10)
		m.navButton(c, m.tr("All items", "全部条目"), m.filter == 0, func() { m.filter = 0; m.applyFilter() })
		m.navButton(c, m.tr("Favorites", "收藏"), m.filter == 1, func() { m.filter = 1; m.applyFilter() })
		m.navButton(c, m.tr("Trash", "回收站"), m.filter == 2, func() { m.filter = 2; m.applyFilter() })
		ui.Divider(c)
		ui.Text(c, m.tr("Types", "类型")).Muted().FontSize(11)
		m.navButton(c, m.tr("Logins", "登录"), m.typeFilter == core.ItemTypeLogin, func() { m.typeFilter = toggleType(m.typeFilter, core.ItemTypeLogin); m.applyFilter() })
		m.navButton(c, m.tr("Notes", "笔记"), m.typeFilter == core.ItemTypeNote, func() { m.typeFilter = toggleType(m.typeFilter, core.ItemTypeNote); m.applyFilter() })
		m.navButton(c, m.tr("Identities", "身份"), m.typeFilter == core.ItemTypeIdentity, func() { m.typeFilter = toggleType(m.typeFilter, core.ItemTypeIdentity); m.applyFilter() })
		ui.Spacer(c).Grow(1)
		if ui.Button(c, m.tr("Settings", "设置")).Clicked() {
			m.screen = screenSettings
			m.errorText = ""
		}
		if ui.Button(c, m.tr("Lock", "锁定")).Clicked() {
			m.lock()
		}
		ui.Text(c, m.path).Muted().FontSize(10)
	})
}

func toggleType(current, want int) int {
	if current == want {
		return 0
	}
	return want
}

func (m *App) navButton(c ui.C, label string, active bool, action func()) {
	if active {
		label = "• " + label
	}
	box := ui.Button(c, label).FillWidth().Justify(ui.Start).Ghost()
	if box.Clicked() {
		action()
	}
}

func (m *App) listPane(c ui.C, theme *uiTheme) {
	ui.Column(c).Width(380).FillHeight().Pad(16).Gap(10).Border(1, theme.Border).Children(func() {
		ui.Row(c).Gap(8).Children(func() {
			ui.TextField(c, &m.query, "", m.tr("Search title, username or notes", "搜索标题、用户名或备注")).Grow(1)
			if ui.Button(c, "+").Clicked() {
				m.beginEdit(nil)
			}
		})
		if m.status != "" {
			ui.Text(c, m.status).Muted().FontSize(11)
		}
		if len(m.itemList) == 0 {
			ui.Column(c).Fill().Justify(ui.Center).Items(ui.Center).Children(func() {
				ui.Text(c, m.tr("No items match.", "没有匹配的条目。")).Muted()
			})
			return
		}
		m.listState.Key = func(i int) int { return i }
		m.listState.Label = func(i int) string { return m.itemList[i].Title() }
		ui.List(c, &m.listState, len(m.itemList), func(row ui.ListRow) {
			item := m.itemList[row.Index]
			background := theme.Card
			if item.ID == m.selectedID {
				background = theme.Muted
			}
			row.Element.FillWidth().Pad(10).Gap(4).Background(background).Radius(8).Children(func() {
				ui.Column(c).FillWidth().Gap(2).Children(func() {
					ui.Row(c).Gap(6).Children(func() {
						ui.Text(c, item.Title()).Bold()
						if item.Favorite {
							ui.Text(c, "★").Color(theme.WarningColor())
						}
					})
					ui.Text(c, item.Subtitle()).Muted().FontSize(12).Ellipsis()
				})
			})
		}).Grow(1)
		if m.listState.Changed() {
			if index := m.listState.Selected(); index >= 0 && index < len(m.itemList) {
				m.selectedID = m.itemList[index].ID
				m.status = ""
			}
		}
	})
}

func (m *App) detailPane(c ui.C, theme *uiTheme) {
	item := m.selectedItem()
	ui.Column(c).Fill().FillHeight().Pad(24).Gap(12).Children(func() {
		if item == nil {
			ui.Column(c).Fill().Justify(ui.Center).Items(ui.Center).Children(func() {
				ui.Text(c, m.tr("Select an item", "选择一个条目")).FontSize(18).Muted()
			})
			return
		}
		m.itemHeader(c, item)
		ui.Divider(c)
		ui.Scroll(c).Grow(1).Children(func() {
			m.itemDetail(c, item)
		})
	})
}

func (m *App) itemHeader(c ui.C, item *core.ItemData) {
	ui.Row(c).FillWidth().Gap(10).Children(func() {
		ui.Column(c).Grow(1).Gap(2).Children(func() {
			ui.Row(c).Gap(8).Children(func() {
				ui.Text(c, item.Title()).FontSize(24).Bold()
				ui.Badge(c, itemTypeName(item.ItemType, m.lang))
			})
			ui.Text(c, item.Subtitle()).Muted()
		})
		if ui.Button(c, "★").Clicked() {
			m.toggleFavorite()
		}
		if ui.Button(c, m.tr("Edit", "编辑")).Clicked() {
			m.beginEdit(item)
		}
		if item.Deleted {
			if ui.Button(c, m.tr("Restore", "恢复")).Clicked() {
				m.deleteSelected()
			}
		} else if ui.Button(c, m.tr("Delete", "删除")).Clicked() {
			m.deleteSelected()
		}
	})
}

func (m *App) itemDetail(c ui.C, item *core.ItemData) {
	theme := c.Theme()
	var rows []ui.AccordionItem
	switch item.ItemType {
	case core.ItemTypeLogin:
		login := item.Login
		rows = append(rows, ui.AccordionItem{Title: m.tr("Login", "登录信息"), Content: func() {
			ui.Column(c).FillWidth().Gap(8).Children(func() {
				m.detailRow(c, m.tr("Username", "用户名"), login.Username, true)
				password := login.Password
				if !m.showSecret {
					password = strings.Repeat("•", len([]rune(password)))
				}
				ui.Row(c).Gap(8).Children(func() {
					ui.Column(c).Grow(1).Gap(2).Children(func() {
						ui.Text(c, m.tr("Password", "密码")).Muted().FontSize(11)
						ui.Text(c, password)
					})
					if ui.Button(c, m.tr("Show", "显示")).Clicked() {
						m.showSecret = !m.showSecret
					}
					if ui.Button(c, m.tr("Copy", "复制")).Clicked() {
						m.copyText(login.Password)
					}
				})
				if len(login.Websites) > 0 {
					m.detailRow(c, m.tr("Websites", "网站"), strings.Join(login.Websites, "\n"), true)
				}
				if login.Memo != "" {
					ui.Text(c, m.tr("Notes", "备注")).Muted().FontSize(11)
					ui.Paragraph(c, login.Memo, 0)
				}
			})
		}})
		rows = append(rows, ui.AccordionItem{Title: m.tr("Two-factor authentication", "两步验证"), Content: func() {
			if login.Totp == nil || login.Totp.Secret == nil {
				ui.Text(c, m.tr("No TOTP configured.", "未配置 TOTP。")).Muted()
				return
			}
			code, err := core.GetTOTP(login.Totp)
			if err != nil {
				ui.Text(c, err.Error()).Color(theme.Danger)
				return
			}
			ui.Row(c).Gap(12).Children(func() {
				ui.Text(c, code).FontSize(30).Bold()
				ui.Column(c).Gap(2).Children(func() {
					remaining := int64(login.Totp.Period) - (core.NowSeconds() % int64(max(login.Totp.Period, 1)))
					ui.Text(c, fmt.Sprintf("%ds", remaining)).Muted()
					ui.Text(c, valueOrDefault(login.Totp.Issuer, "")).Muted().FontSize(11)
				})
				if ui.Button(c, m.tr("Copy", "复制")).Clicked() {
					m.copyText(code)
				}
			})
		}})
	case core.ItemTypeNote:
		note := item.Note
		rows = append(rows, ui.AccordionItem{Title: m.tr("Secure note", "安全笔记"), Content: func() {
			ui.Paragraph(c, note.Content, 0)
		}})
		rows = append(rows, ui.AccordionItem{Title: m.tr("Metadata", "元数据"), Content: func() {
			m.detailRow(c, m.tr("Updated", "更新时间"), formatTime(item.UpdatedAt), false)
			m.detailRow(c, m.tr("Type", "类型"), itemTypeName(item.ItemType, m.lang), false)
		}})
	case core.ItemTypeIdentity:
		identity := item.Identity
		rows = append(rows, ui.AccordionItem{Title: m.tr("Identity", "身份信息"), Content: func() {
			ui.Column(c).FillWidth().Gap(8).Children(func() {
				m.detailRow(c, m.tr("Name", "姓名"), identity.Name, true)
				m.detailRow(c, m.tr("Email", "邮箱"), identity.Email, true)
				m.detailRow(c, m.tr("Passport", "护照"), identity.PassportNumber, false)
				m.detailRow(c, m.tr("Identity number", "身份证号"), identity.IdentityNumber, false)
				m.detailRow(c, m.tr("Tax number", "税号"), identity.TaxNumber, false)
				m.detailRow(c, m.tr("Mobile", "手机"), strings.Join(identity.Mobiles, "\n"), true)
				m.detailRow(c, m.tr("Telephone", "电话"), strings.Join(identity.Telephones, "\n"), true)
				m.detailRow(c, m.tr("Address", "地址"), identity.Address, true)
				m.detailRow(c, m.tr("ZIP", "邮编"), identity.ZipCode, false)
				if identity.Memo != "" {
					ui.Text(c, m.tr("Notes", "备注")).Muted().FontSize(11)
					ui.Paragraph(c, identity.Memo, 0)
				}
			})
		}})
		rows = append(rows, ui.AccordionItem{Title: m.tr("Metadata", "元数据"), Content: func() {
			m.detailRow(c, m.tr("Updated", "更新时间"), formatTime(item.UpdatedAt), false)
		}})
	}
	ui.Accordion(c, m.detailAccordion, rows)
}

func (m *App) detailRow(c ui.C, label, value string, copyable bool) {
	if value == "" {
		return
	}
	ui.Row(c).FillWidth().Gap(8).Children(func() {
		ui.Column(c).Grow(1).Gap(2).Children(func() {
			ui.Text(c, label).Muted().FontSize(11)
			ui.Text(c, value)
		})
		if copyable && ui.Button(c, m.tr("Copy", "复制")).Clicked() {
			m.copyText(value)
		}
	})
}

func (m *App) editPage(c ui.C) {
	if m.draft == nil {
		m.screen = screenMain
		return
	}
	ui.Column(c).Fill().Pad(24).Gap(12).Children(func() {
		ui.Row(c).Gap(10).Children(func() {
			title := m.tr("New item", "新建条目")
			if m.draft.ID != 0 {
				title = m.tr("Edit item", "编辑条目")
			}
			ui.Text(c, title).FontSize(24).Bold()
			ui.Spacer(c).Grow(1)
			if ui.Button(c, m.tr("Cancel", "取消")).Clicked() {
				m.screen = screenMain
				m.errorText = ""
			}
			if ui.Button(c, m.tr("Save", "保存")).Clicked() {
				m.saveDraft()
			}
		})
		m.errorLabel(c)
		if m.draft.ID == 0 {
			ui.Row(c).Gap(8).Children(func() {
				m.typeButton(c, core.ItemTypeLogin, m.tr("Login", "登录"))
				m.typeButton(c, core.ItemTypeNote, m.tr("Note", "笔记"))
				m.typeButton(c, core.ItemTypeIdentity, m.tr("Identity", "身份"))
			})
		}
		ui.Scroll(c).Grow(1).Children(func() {
			ui.Column(c).Width(640).Gap(10).Children(func() {
				switch m.draft.ItemType {
				case core.ItemTypeLogin:
					m.editLogin(c)
				case core.ItemTypeNote:
					m.editNote(c)
				case core.ItemTypeIdentity:
					m.editIdentity(c)
				}
			})
		})
		ui.Text(c, m.tr("Secrets are encrypted before they are written to disk.", "机密写入磁盘前会先加密。")).Muted().FontSize(11)
	})
}

func (m *App) typeButton(c ui.C, itemType int, label string) {
	if m.draftType == itemType {
		label = "• " + label
	}
	if ui.Button(c, label).Clicked() {
		m.draftType = itemType
		m.draft.ItemType = itemType
		m.draft.Login, m.draft.Note, m.draft.Identity = nil, nil, nil
		switch itemType {
		case core.ItemTypeLogin:
			m.draft.Login = &core.LoginFields{}
		case core.ItemTypeNote:
			m.draft.Note = &core.NoteFields{}
		case core.ItemTypeIdentity:
			m.draft.Identity = &core.IdentityFields{}
		}
	}
}

func (m *App) editLogin(c ui.C) {
	login := m.draft.Login
	ui.TextField(c, &login.Title, m.tr("Title", "标题"), "").Width(600)
	ui.TextField(c, &login.Username, m.tr("Username", "用户名"), "").Width(600)
	ui.TextField(c, &login.Password, m.tr("Password", "密码"), "").Secure().Width(600)
	ui.Row(c).Gap(8).Children(func() {
		if ui.Button(c, m.tr("Generate", "生成")).Clicked() {
			if value, err := core.GeneratePassword(20, core.StyleAlphabetNumberSymbol); err == nil {
				login.Password = value
			}
		}
		if ui.Button(c, m.tr("Copy password", "复制密码")).Clicked() {
			m.copyText(login.Password)
		}
	})
	ui.TextField(c, &m.websites, m.tr("Websites (comma separated)", "网站（逗号分隔）"), "").Width(600)
	ui.TextArea(c, &login.Memo, m.tr("Notes", "备注"), "").Height(90).Width(600)
	ui.TextField(c, &m.totpSecret, m.tr("TOTP secret", "TOTP 密钥"), "JBSWY3DPEHPK3PXP").Width(600)
	ui.TextField(c, &m.totpIssuer, m.tr("TOTP issuer", "TOTP 发行方"), "").Width(600)
	if ui.Button(c, m.tr("Use TOTP", "启用 TOTP")).Clicked() && strings.TrimSpace(m.totpSecret) != "" {
		totp := core.DefaultTotp()
		secret := strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(m.totpSecret), " ", ""))
		totp.Secret = &secret
		if m.totpIssuer != "" {
			issuer := m.totpIssuer
			totp.Issuer = &issuer
		}
		login.Totp = &totp
	}
}

func (m *App) editNote(c ui.C) {
	note := m.draft.Note
	ui.TextField(c, &note.Title, m.tr("Title", "标题"), "").Width(600)
	ui.TextArea(c, &note.Content, m.tr("Content", "内容"), "").Height(300).Width(600)
}

func (m *App) editIdentity(c ui.C) {
	identity := m.draft.Identity
	ui.TextField(c, &identity.Name, m.tr("Name", "姓名"), "").Width(600)
	ui.TextField(c, &identity.Email, m.tr("Email", "邮箱"), "").Width(600)
	ui.TextField(c, &identity.PassportNumber, m.tr("Passport", "护照"), "").Width(600)
	ui.TextField(c, &identity.IdentityNumber, m.tr("Identity number", "身份证号"), "").Width(600)
	ui.TextField(c, &identity.TaxNumber, m.tr("Tax number", "税号"), "").Width(600)
	ui.TextField(c, &m.mobiles, m.tr("Mobiles (comma separated)", "手机（逗号分隔）"), "").Width(600)
	ui.TextField(c, &m.telephones, m.tr("Telephones (comma separated)", "电话（逗号分隔）"), "").Width(600)
	ui.TextField(c, &identity.Address, m.tr("Address", "地址"), "").Width(600)
	ui.TextField(c, &identity.ZipCode, m.tr("ZIP", "邮编"), "").Width(600)
	ui.TextArea(c, &identity.Memo, m.tr("Notes", "备注"), "").Height(90).Width(600)
}

func (m *App) pairPage(c ui.C) {
	theme := c.Theme()
	if m.pairRequest == nil {
		m.screen = screenMain
		return
	}
	request := m.pairRequest
	ui.Column(c).Fill().Pad(32).Gap(16).Children(func() {
		ui.Text(c, m.tr("Browser extension pairing", "浏览器扩展配对")).FontSize(24).Bold()
		ui.Text(c, m.tr("A browser extension wants to access this vault.", "一个浏览器扩展请求访问此密码库。")).Muted()
		ui.Column(c).Width(560).Pad(18).Gap(10).Background(theme.Card).Border(1, theme.Border).Radius(10).Children(func() {
			ui.Row(c).Gap(12).Children(func() {
				ui.Text(c, m.tr("Name", "名称")).Muted().Width(80)
				ui.Text(c, request.Name).Bold()
			})
			ui.Row(c).Gap(12).Children(func() {
				ui.Text(c, m.tr("Device", "设备")).Muted().Width(80)
				ui.Text(c, request.Device)
			})
		})
		ui.Text(c, m.tr("Only approve if you started this pairing request.", "仅当你本人发起了此配对请求时才批准。")).Muted().FontSize(11)
		ui.Row(c).Gap(10).Children(func() {
			if ui.Button(c, m.tr("Approve", "批准")).Clicked() {
				m.completePair(true)
			}
			if ui.Button(c, m.tr("Reject", "拒绝")).Outline().Clicked() {
				m.completePair(false)
			}
		})
	})
}

func (m *App) completePair(approve bool) {
	if m.pairRequest == nil {
		return
	}
	if err := m.vault.ApproveExtension(m.pairRequest.ID, approve); err != nil {
		m.errorText = err.Error()
		return
	}
	m.pairRequest = nil
	m.errorText = ""
	m.screen = m.pairReturn
	if m.screen == screenPair {
		m.screen = screenMain
	}
}

func (m *App) settingsPage(c ui.C) {
	theme := c.Theme()
	ui.Column(c).Fill().Pad(24).Gap(14).Children(func() {
		ui.Row(c).Children(func() {
			ui.Text(c, m.tr("Settings", "设置")).FontSize(24).Bold()
			ui.Spacer(c).Grow(1)
			if ui.Button(c, m.tr("Back", "返回")).Clicked() {
				m.screen = screenMain
				m.errorText = ""
			}
		})
		m.errorLabel(c)
		ui.Scroll(c).Grow(1).Children(func() {
			ui.Column(c).Width(760).Gap(8).Children(func() {
				ui.Accordion(c, m.accordion, []ui.AccordionItem{
					{Title: m.tr("General", "常规"), Content: func() { m.settingsGeneral(c, theme) }},
					{Title: m.tr("Security", "安全"), Content: func() { m.settingsSecurity(c) }},
					{Title: m.tr("Password generator", "密码生成器"), Content: func() { m.settingsGenerator(c) }},
					{Title: m.tr("Browser extension", "浏览器扩展"), Content: func() { m.settingsExtensions(c) }},
					{Title: m.tr("About", "关于"), Content: func() { m.settingsAbout(c) }},
				})
			})
		})
	})
}

func (m *App) settingsGeneral(c ui.C, theme *uiTheme) {
	ui.Row(c).Gap(16).Children(func() {
		ui.Column(c).Width(280).Gap(6).Children(func() {
			ui.Text(c, m.tr("Language", "语言")).Muted().FontSize(11)
			ui.Select(c, &m.lang, []string{"zh", "en"}, func(value string) string {
				if value == "zh" {
					return "中文"
				}
				return "English"
			})
		})
		ui.Column(c).Width(280).Gap(6).Children(func() {
			ui.Text(c, m.tr("Theme", "主题")).Muted().FontSize(11)
			ui.Select(c, &m.themeName, []string{"light", "dark"}, func(value string) string {
				if value == "dark" {
					return m.tr("Dark", "深色")
				}
				return m.tr("Light", "浅色")
			})
		})
	})
	ui.Row(c).Gap(16).Children(func() {
		ui.Column(c).Width(280).Gap(6).Children(func() {
			ui.Text(c, m.tr("Auto-lock after minutes (0 = never)", "自动锁定分钟数（0 = 不锁定）")).Muted().FontSize(11)
			ui.TextField(c, &m.autoLockText, "", "10").Width(120)
		})
		ui.Column(c).Width(280).Gap(6).Children(func() {
			ui.Text(c, m.tr("Clear clipboard after minutes (0 = never)", "剪贴板清除分钟数（0 = 不清除）")).Muted().FontSize(11)
			ui.TextField(c, &m.clearClipText, "", "1").Width(120)
		})
	})
	ui.Checkbox(c, &m.keepTray, m.tr("Keep tray icon and close to tray", "保留托盘图标并关闭到托盘"))
	ui.Row(c).Gap(10).Children(func() {
		if ui.Button(c, m.tr("Save settings", "保存设置")).Clicked() {
			m.saveSettings()
		}
		ui.Text(c, m.tr("Theme changes apply immediately after saving.", "主题在保存后立即生效。")).Muted().FontSize(11)
	})
	_ = theme
}

func (m *App) saveSettings() {
	if m.vault == nil {
		return
	}
	var autoLock, clearClip int64
	fmt.Sscanf(strings.TrimSpace(m.autoLockText), "%d", &autoLock)
	fmt.Sscanf(strings.TrimSpace(m.clearClipText), "%d", &clearClip)
	if autoLock < 0 {
		autoLock = 0
	}
	if clearClip < 0 {
		clearClip = 0
	}
	m.autoLock, m.clearClipboard = autoLock, clearClip
	_ = m.vault.SetSettingInt(core.SettingAutoLock, autoLock)
	_ = m.vault.SetSettingInt(core.SettingClearClipboard, clearClip)
	_ = m.vault.SetSetting(core.SettingLanguage, m.lang)
	_ = m.vault.SetSetting(core.SettingTheme, m.themeName)
	_ = m.vault.SetSettingInt(core.SettingKeepTrayIcon, boolToInt(m.keepTray))
	if m.themeName == "dark" {
		m.theme = uiDarkTheme()
	} else {
		m.theme = uiLightTheme()
	}
	m.infoText = m.tr("Settings saved.", "设置已保存。")
}

func (m *App) settingsSecurity(c ui.C) {
	ui.Text(c, m.tr("Change master password", "修改主密码")).Bold()
	ui.TextField(c, &m.oldPassword, m.tr("Current password", "当前密码"), "").Secure().Width(360)
	ui.TextField(c, &m.newPassword, m.tr("New password", "新密码"), "").Secure().Width(360)
	ui.TextField(c, &m.newPassword2, m.tr("Confirm new password", "确认新密码"), "").Secure().Width(360)
	if ui.Button(c, m.tr("Change password", "修改密码")).Clicked() {
		if len([]rune(m.newPassword)) < core.PasswordMinLength {
			m.errorText = fmt.Sprintf(m.tr("Password must be at least %d characters.", "密码至少需要 %d 个字符。"), core.PasswordMinLength)
		} else if m.newPassword != m.newPassword2 {
			m.errorText = m.tr("Passwords do not match.", "两次输入的密码不一致。")
		} else if changed, err := m.vault.ChangeMasterPassword(m.oldPassword, m.newPassword); err != nil {
			m.errorText = err.Error()
		} else if !changed {
			m.errorText = m.tr("Current password is incorrect.", "当前密码不正确。")
		} else {
			m.oldPassword, m.newPassword, m.newPassword2 = "", "", ""
			m.errorText = ""
			m.infoText = m.tr("Master password changed.", "主密码已修改。")
		}
	}
}

func (m *App) settingsGenerator(c ui.C) {
	ui.Row(c).Gap(16).Children(func() {
		ui.Column(c).Width(160).Gap(6).Children(func() {
			ui.Text(c, m.tr("Length", "长度")).Muted().FontSize(11)
			ui.TextField(c, &m.genLength, "", "16").Width(100)
		})
		ui.Column(c).Width(260).Gap(6).Children(func() {
			ui.Text(c, m.tr("Style", "样式")).Muted().FontSize(11)
			ui.Select(c, &m.genStyle, []int{core.StyleAlphabetNumber, core.StyleAlphabet, core.StyleNumber, core.StyleAlphabetNumberSymbol}, func(value int) string {
				switch value {
				case core.StyleAlphabet:
					return m.tr("Letters", "仅字母")
				case core.StyleNumber:
					return m.tr("Digits", "仅数字")
				case core.StyleAlphabetNumberSymbol:
					return m.tr("Letters, digits, symbols", "字母、数字、符号")
				default:
					return m.tr("Letters and digits", "字母和数字")
				}
			})
		})
	})
	if ui.Button(c, m.tr("Generate password", "生成密码")).Clicked() {
		length := 16
		fmt.Sscanf(strings.TrimSpace(m.genLength), "%d", &length)
		if value, err := core.GeneratePassword(length, m.genStyle); err != nil {
			m.errorText = err.Error()
		} else {
			m.genResult = value
		}
	}
	if m.genResult != "" {
		ui.Row(c).Gap(8).Children(func() {
			ui.TextField(c, &m.genResult, "", "").Grow(1)
			if ui.Button(c, m.tr("Copy", "复制")).Clicked() {
				m.copyText(m.genResult)
			}
		})
	}
}

func (m *App) settingsExtensions(c ui.C) {
	ui.Text(c, m.tr("Chrome extension", "Chrome 扩展")).Bold()
	ui.Text(c, m.tr("Paired extensions can read items and fill passwords through 127.0.0.1:27432.", "已配对的扩展可通过 127.0.0.1:27432 读取条目并填充密码。")).Muted().FontSize(11)
	extensions, err := m.vault.GetExtensions()
	if err != nil {
		ui.Text(c, err.Error()).Color(c.Theme().Danger)
		return
	}
	if len(extensions) == 0 {
		ui.Text(c, m.tr("No extension is paired.", "尚未配对任何扩展。")).Muted()
		return
	}
	for _, extension := range extensions {
		extension := extension
		ui.Row(c).FillWidth().Gap(12).PadSides(8, 0, 8, 0).Children(func() {
			ui.Column(c).Grow(1).Gap(2).Children(func() {
				ui.Text(c, extension.Name).Bold()
				ui.Text(c, extension.Device).Muted().FontSize(11)
			})
			status := m.tr("Paired", "已配对")
			if !extension.Approve {
				status = m.tr("Pending", "待批准")
			}
			ui.Text(c, status).Muted().FontSize(11)
			if extension.Approve {
				if ui.Button(c, m.tr("Unpair", "解除配对")).Outline().Clicked() {
					m.setExtensionApproval(extension.ID, false)
				}
			} else {
				if ui.Button(c, m.tr("Approve", "批准")).Clicked() {
					m.setExtensionApproval(extension.ID, true)
				}
				if ui.Button(c, m.tr("Reject", "拒绝")).Outline().Clicked() {
					m.setExtensionApproval(extension.ID, false)
				}
			}
		})
	}
}

func (m *App) setExtensionApproval(id int64, approve bool) {
	if err := m.vault.ApproveExtension(id, approve); err != nil {
		m.errorText = err.Error()
		return
	}
	m.errorText = ""
	m.inv.Invalidate()
}

func (m *App) settingsAbout(c ui.C) {
	ui.Text(c, appName+" "+m.tr("Go edition", "Go 版")).Bold()
	ui.Text(c, m.tr("Native desktop client built with Go and Viva.", "使用 Go 与 Viva 构建的原生桌面客户端。")).Muted()
	ui.Text(c, m.tr("Vault", "密码库")+": "+m.path).Muted().FontSize(11)
	ui.Text(c, "HTTP 127.0.0.1:27432").Muted().FontSize(11)
	ui.Text(c, "GPL-3.0").Muted().FontSize(11)
}

func itemTypeName(itemType int, lang string) string {
	zh := lang != "en"
	switch itemType {
	case core.ItemTypeLogin:
		if zh {
			return "登录"
		}
		return "Login"
	case core.ItemTypeNote:
		if zh {
			return "笔记"
		}
		return "Note"
	case core.ItemTypeIdentity:
		if zh {
			return "身份"
		}
		return "Identity"
	}
	return "?"
}

func valueOrDefault(value *string, fallback string) string {
	if value == nil || *value == "" {
		return fallback
	}
	return *value
}

func boolToInt(value bool) int64 {
	if value {
		return 1
	}
	return 0
}

func formatTime(millis int64) string {
	if millis <= 0 {
		return "-"
	}
	return fmt.Sprintf("%s", timeFromMillis(millis).Format("2006-01-02 15:04"))
}

var _ = fmt.Sprintf
