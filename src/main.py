# -*- coding: utf-8 -*-

from burp import IBurpExtender
from burp import IBurpExtenderCallbacks
from burp import IContextMenuFactory
from burp import IScannerListener
from burp import ITab
from burp import IScanIssue
from burp import IHttpService

from java.awt import BorderLayout
from java.awt import GridLayout
from java.awt import FlowLayout
from java.awt import Dimension
from java.awt import Color
from java.awt import Font

from java.awt.event import ActionListener
from java.awt.event import ItemListener


from javax.swing import Box
from javax.swing import BoxLayout
from javax.swing import JLabel
from javax.swing import JPanel
from javax.swing import JButton
from javax.swing import JOptionPane
from javax.swing import (JMenuItem)
from javax.swing import JCheckBox
from javax.swing import JScrollPane
from javax.swing import JTextField
from javax.swing import ImageIcon
from javax.swing import SwingConstants
from javax.swing import SwingUtilities
from javax.swing.event import DocumentListener

from javax.swing.border import EmptyBorder

from java.net import URL
import java.lang.ClassLoader

from java.util import ArrayList
from java.util import Arrays
from java.util import Base64

import os
import re
import sys
import csv
import json
import time
import uuid
import hashlib
import traceback

from threading import Thread, Lock


class CheckboxSelectionListener(ActionListener):
    def __init__(self, checkboxes, selected, on_change=None):
        self.checkboxes = checkboxes
        self.selected = selected
        self.on_change = on_change

    def actionPerformed(self, event):
        for checkbox, issue, search_text in self.checkboxes:
            checkbox.setSelected(self.selected)
        if self.on_change:
            self.on_change()


class IssueSelectionListener(ItemListener):
    def __init__(self, on_change):
        self.on_change = on_change

    def itemStateChanged(self, event):
        self.on_change()


class IssueFilterDocumentListener(DocumentListener):
    def __init__(self, on_change):
        self.on_change = on_change

    def changedUpdate(self, event):
        self.on_change()

    def insertUpdate(self, event):
        self.on_change()

    def removeUpdate(self, event):
        self.on_change()


# handles ASCII encoding errors.
reload(sys)
sys.setdefaultencoding('utf-8')


class BurpExtender(IBurpExtender, IScannerListener, IContextMenuFactory,
                   ActionListener, ITab, IHttpService, IScanIssue,
                   IBurpExtenderCallbacks):

    CSV_CONTENT_LIMIT = 1024
    ALLOWED_PAYLOAD_MIME_TYPES = set([
        'text/html', 'text/plain', 'text/xml', 'text/json',
        'application/xml', 'application/json', 'application/xhtml+xml'
    ])

    def __init__(self):
        self.msgrel = False
        self.projectChoiceMade = False
        self.projectId = None
        self.isActionActive = False
        self.isSending = False
        self.sendThread = None
        self.lastActionStartedAt = 0
        self.actionLock = Lock()
        self.uploadLock = Lock()
        self.submittedFileIds = set()
        print("[+] Loading... GAT CORE Extension")

    def registerExtenderCallbacks(self, callbacks):
        """
        registrar classes
        """
        self._callbacks = callbacks
        self._helpers = self._callbacks.getHelpers()
        self._callbacks.setExtensionName("GAT CORE Integration")

        self.gui_elements = self.build_gui()
        callbacks.customizeUiComponent(self.gui_elements)
        callbacks.addSuiteTab(self)

        self._callbacks.registerContextMenuFactory(self)
        self._callbacks.registerScannerListener(self)

        save_setting = self._callbacks.saveExtensionSetting
        save_setting('project_id', None)

        self.reload_config()
        print("[+] GAT CORE Extension loaded!")

    def newScanIssue(self, issue):
        print("[+] Issues found (%s)" % issue.getIssueName())
        return

    def actionTarget(self, event):
        if not self.actionLock.acquire(False):
            print("[i] Another send action is already being processed; "
                  "repeated action ignored.")
            return
        try:
            now = time.time()
            send_thread = getattr(self, 'sendThread', None)
            send_thread_alive = (
                send_thread is not None and send_thread.isAlive())
            if self.isSending and not send_thread_alive:
                print("[+] Previous GAT upload worker is no longer running; "
                      "resetting send state.")
                self.isSending = False
            if self.isActionActive:
                print("[i] Another send action is already being processed; "
                      "repeated action ignored.")
                return
            if self.isSending:
                print("[i] GAT upload already in progress; "
                      "repeated send action ignored.")
                return
            # Ignore repeated context-menu events caused by a double click.
            if now - self.lastActionStartedAt < 5:
                print("[i] Repeated send action ignored "
                      "(the previous send finished moments ago).")
                return

            self.lastActionStartedAt = now
            self.isActionActive = True
            self._actionTarget(event)
        finally:
            self.isActionActive = False
            # Start the repeat-action guard when the modal flow finishes, not
            # when it opens. This blocks queued Burp events after Cancel or X.
            self.lastActionStartedAt = time.time()
            self.actionLock.release()

    def _actionTarget(self, event):
        print("*" * 80)

        self.fileId = []
        requestResponses = self.invocation.getSelectedMessages()
        chosts, ihosts = self.countHostIssues(requestResponses)

        if not self.projectChoiceMade:
            panelinput = JPanel()
            panelinput.add(JLabel("Project ID: "))
            projectq = JTextField(20)
            projectq.setText(self.projectId or "")
            panelinput.add(projectq)

            result = JOptionPane.showOptionDialog(
                None,
                panelinput,
                "Which project to send Issues?",
                JOptionPane.DEFAULT_OPTION,
                JOptionPane.QUESTION_MESSAGE,
                None, ["OK", "No Project"], "OK"
            )

            if result == -1:
                print("[-] Sending of Issues cancelled!")
                return

            if result == JOptionPane.OK_OPTION:
                selected_project_id = str(projectq.getText()).strip()
                self.projectId = selected_project_id
                if not re.match('^[0-9a-fA-F]{24}$', self.projectId):
                    self.projectId = None
                    mess = "Project Id, invalid format!".decode("utf8")
                    JOptionPane.showMessageDialog(
                        None,
                        mess,
                        "Error",
                        JOptionPane.ERROR_MESSAGE)

                    return
                self.project_id.setText(self.projectId)
                self.projectChoiceMade = True
            elif result == 1:
                self.projectId = None
                self.project_id.setText("")
                self.projectChoiceMade = True
            else:
                print("[-] Sending of Issues cancelled!")
                return

        allIssues = []
        seenHosts = set()
        targetHosts = []
        skippedFalsePositives = 0
        for reqResp in requestResponses:
            service = reqResp.getHttpService()
            protocol = service.getProtocol()
            host = service.getHost()
            port = service.getPort()
            hostKey = (protocol.lower(), host.lower(), port)
            if hostKey in seenHosts:
                continue
            seenHosts.add(hostKey)
            targetHosts.append("{}://{}:{}".format(protocol, host, port))
            print("[+] Selected target: {}://{}:{}".format(
                protocol, host, port))

            requestIssues = self.getIssuesForService(service)

            if requestIssues:
                if len(requestIssues) > 0:
                    for i in requestIssues:
                        scanissue = i
                        if scanissue.getIssueName() not in ['']:
                            sep = "<br><hr><br>"
                            issue = {}
                            issue['Tool_Type'] = "BURP"
                            IssueType = scanissue.getIssueType()
                            IssueName = scanissue.getIssueName()
                            IssueCrit = str(scanissue.getSeverity() or "").strip()
                            if IssueCrit.lower() == "false positive":
                                skippedFalsePositives += 1
                                continue

                            IssueConf = scanissue.getConfidence()
                            issue_url = scanissue.getUrl()
                            protocol = issue_url.getProtocol()
                            host = issue_url.getHost()
                            IssuePath = self.getIssueRequestPath(scanissue)
                            IssueDesc = scanissue.getIssueDetail()
                            IssueDescBk = scanissue.getIssueBackground()
                            IssueRecom = scanissue.getRemediationDetail()
                            IssueRecomBk = scanissue.getRemediationBackground()

                            if not IssueType:
                                IssueType = 0

                            if IssueName:
                                issue['DetailsFinding_Title'] = IssueName
                                issue['Recomenation_Title'] = IssueName
                            else:
                                issue['DetailsFinding_Title'] = "No Issue name"
                                issue['Recomenation_Title'] = "No Issue name"

                            issue['IssueType'] = "burp-{}".format(
                                hashlib.md5(
                                    "{}{}".format(
                                        IssueType,
                                        issue['DetailsFinding_Title']
                                    ).encode("utf-8")
                                ).hexdigest()
                            )

                            if "information" in IssueCrit.lower():
                                IssueCrit = "Informative"
                                sTag = ""
                            else:
                                sTag = ""

                            if IssueCrit:
                                issue['Severity'] = IssueCrit
                            else:
                                issue['Severity'] = "Informative"

                            issue['Web_Application_URI'] = "{}://{}".format(
                                protocol, host)

                            if IssuePath:
                                issue['Web_Application_Path'] = IssuePath
                            else:
                                issue['Web_Application_Path'] = "/"

                            if IssueConf:
                                issue['fTag'] = IssueConf
                            else:
                                issue['fTag'] = " "

                            issue['sTag'] = sTag

                            if IssueDescBk is not None:
                                issue['Description'] = IssueDescBk.replace(
                                    "\n", ""
                                )
                            else:
                                issue['Description'] = ""

                            if IssueDesc is not None:
                                issue['Description'] += "{}{}".format(
                                    sep,
                                    IssueDesc.replace(
                                        "\n", ""
                                    )
                                )

                            if IssueRecomBk is not None:
                                issue[
                                    'Recommendation'
                                ] = IssueRecomBk.replace(
                                    "\n", ""
                                )
                            else:
                                issue['Recommendation'] = IssueName

                            if IssueRecom is not None:
                                issue['Recommendation'] += "{}{}".format(
                                    sep,
                                    IssueRecom.replace(
                                        "\n", ""
                                    )
                                )

                            issue.update(
                                self.createContentColumns(scanissue))

                            allIssues.append(issue)

        if skippedFalsePositives:
            print("[+] Excluded {} Burp false-positive issue(s).".format(
                skippedFalsePositives))

        selectedIssues = self.selectIssues(allIssues, targetHosts)
        if selectedIssues is None:
            print("[-] Sending of Issues cancelled!")
            return
        if not selectedIssues:
            print("[-] No Issues selected for sending")
            return

        self.fileId = []
        self.generateReportGat(selectedIssues)
        chosts = len(set(
            issue['Web_Application_URI'] for issue in selectedIssues
        ))
        ihosts = len(selectedIssues)

        # iniciar threads
        print("[+] Thread(s) Started...")
        if self.projectId:
            print("[+] Sending Issues to Project ID: {}".format(
                self.projectId
            ))
        print("[+] Sending {} host(s), total of {} Issue(s),\n".format(
            chosts, ihosts
        ))
        self.isSending = True
        try:
            self.sendThread = self.launchThread(self.sendIssues)
        except Exception:
            self.isSending = False
            raise

    def selectIssues(self, issues, target_hosts=None):
        """Show findings with checkboxes and return only the selected rows."""
        if not issues:
            JOptionPane.showMessageDialog(
                None,
                "No eligible Burp issues were found for the selected hosts.",
                "GAT CORE Integration",
                JOptionPane.INFORMATION_MESSAGE)
            return []

        panel = JPanel()
        panel.setLayout(BoxLayout(panel, BoxLayout.Y_AXIS))
        checkboxes = []

        for issue in issues:
            title = issue.get('DetailsFinding_Title', 'No Issue name')
            if len(title) > 100:
                title = title[:97] + '...'
            label = "{} | {} | {}".format(
                issue.get('Severity', 'Informative'),
                title,
                issue.get('Web_Application_Path', '/'))
            search_text = label.lower()
            checkbox = JCheckBox(label)
            checkbox.setSelected(True)
            checkboxes.append((checkbox, issue, search_text))
            panel.add(checkbox)

        total_count = len(issues)
        count_label = JLabel("")

        def refresh_count():
            selected_count = sum(
                1 for checkbox, issue, search_text in checkboxes
                if checkbox.isSelected())
            count_label.setText(
                "Total de issues: {} | Selecionadas: {}".format(
                    total_count, selected_count))

        def apply_filter():
            query = filter_field.getText().strip().lower()
            for checkbox, issue, search_text in checkboxes:
                checkbox.setVisible(not query or query in search_text)
            panel.revalidate()
            panel.repaint()

        selection_listener = IssueSelectionListener(refresh_count)
        for checkbox, issue, search_text in checkboxes:
            checkbox.addItemListener(selection_listener)

        header = JPanel()
        header.setLayout(BoxLayout(header, BoxLayout.Y_AXIS))

        if target_hosts:
            host_label = JLabel("Host(s): {}".format(
                ", ".join(target_hosts)))
            host_label.setFont(
                host_label.getFont().deriveFont(Font.BOLD))
            header.add(host_label)

        filter_row = JPanel(FlowLayout(FlowLayout.LEFT))
        filter_row.add(JLabel("Filtrar:"))
        filter_field = JTextField(40)
        filter_field.getDocument().addDocumentListener(
            IssueFilterDocumentListener(apply_filter))
        filter_row.add(filter_field)
        header.add(filter_row)

        scroll = JScrollPane(panel)
        scroll.setPreferredSize(Dimension(760, 440))
        controls = JPanel(FlowLayout(FlowLayout.LEFT))
        select_all = JButton("Selecionar tudo")
        select_all.addActionListener(
            CheckboxSelectionListener(checkboxes, True, refresh_count)
        )
        deselect_all = JButton("Desselecionar tudo")
        deselect_all.addActionListener(
            CheckboxSelectionListener(checkboxes, False, refresh_count)
        )
        controls.add(select_all)
        controls.add(deselect_all)
        controls.add(count_label)
        header.add(controls)

        selection_panel = JPanel(BorderLayout())
        selection_panel.add(header, BorderLayout.NORTH)
        selection_panel.add(scroll, BorderLayout.CENTER)

        refresh_count()
        apply_filter()

        result = JOptionPane.showOptionDialog(
            None,
            selection_panel,
            "Selecionar issues do Burp para enviar ao GAT CORE",
            JOptionPane.DEFAULT_OPTION,
            JOptionPane.QUESTION_MESSAGE,
            None,
            ["Enviar selecionadas", "Cancelar"],
            "Enviar selecionadas"
        )

        if result == 1:
            print("[-] Issue selection cancelled by user.")
            return None
        if result != 0:
            print("[-] Issue selection dialog closed without sending.")
            return None
        return [issue for checkbox, issue, search_text in checkboxes
                if checkbox.isSelected()]

    def actionScanner(self):
        pass

    def createMenuItems(self, invocation):
        self.invocation = invocation
        context = invocation.getInvocationContext()
        if context in [invocation.CONTEXT_TARGET_SITE_MAP_TREE]:
            sendToGAT = JMenuItem("Send Issues to GAT CORE")

            sendToGAT.setForeground(Color.GREEN.darker())
            FONT = sendToGAT.getFont()
            sendToGAT.setFont(Font(
                FONT.getFontName(), Font.BOLD, FONT.getSize())
            )

            sendToGAT.addActionListener(self.actionTarget)

            menuItems = ArrayList()
            menuItems.add(sendToGAT)
            return menuItems

        else:
            # TODO: add support for other tools
            pass

    def build_gui(self):
        """Construct GUI elements."""

        Mpanel = JPanel()
        # Mpanel.setLayout(GridLayout(0, 3))
        Mpanel.setLayout(BoxLayout(Mpanel, BoxLayout.X_AXIS))

        panel = JPanel()
        panel.setLayout(None)

        Mpanel.add(Box.createVerticalGlue())
        Mpanel.add(panel)
        Mpanel.add(Box.createVerticalGlue())

        img = os.path.abspath("gat_logo_sticky.png")

        logo = JLabel(
            ImageIcon(img)
        )
        logo.setBounds(150, 40, 165, 49)

        save_btn = JButton(
            'Save', actionPerformed=self.save_config
        )
        save_btn.setBounds(100, 240, 75, 30)
        save_btn.setPreferredSize(Dimension(75, 30))

        limpar_btn = JButton(
            'Limpar ID Projeto', actionPerformed=self.clsProjectId
        )
        limpar_btn.setBounds(250, 240, 150, 30)
        limpar_btn.setPreferredSize(Dimension(150, 30))

        label_h = JLabel('API Url:')
        label_h.setHorizontalAlignment(SwingConstants.RIGHT)
        label_h.setBounds(0, 120, 95, 30)
        label_h.setPreferredSize(Dimension(100, 30))

        self.host_api = JTextField(50)
        self.host_api.setBounds(100, 120, 300, 30)
        self.host_api.setPreferredSize(Dimension(250, 30))

        label_a = JLabel('API Token:')
        label_a.setHorizontalAlignment(SwingConstants.RIGHT)
        label_a.setBounds(0, 160, 95, 30)
        label_a.setPreferredSize(Dimension(100, 30))

        self.api_token = JTextField(50)
        self.api_token.setBounds(100, 160, 300, 30)
        self.api_token.setPreferredSize(Dimension(250, 30))

        label_p = JLabel('Project ID:')
        label_p.setHorizontalAlignment(SwingConstants.RIGHT)
        label_p.setBounds(0, 200, 95, 30)
        label_p.setPreferredSize(Dimension(100, 30))

        self.project_id = JTextField(50)
        self.project_id.setForeground(Color.orange)
        self.project_id.setBackground(Color.gray)
        self.project_id.setBounds(100, 200, 300, 30)
        self.project_id.setPreferredSize(Dimension(250, 30))
        self.project_id.editable = False

        panel.add(logo)
        panel.add(label_h)
        panel.add(self.host_api)
        panel.add(label_a)
        panel.add(self.api_token)
        panel.add(label_p)
        panel.add(self.project_id)
        panel.add(limpar_btn)
        panel.add(save_btn)

        return Mpanel

    def save_config(self, _):
        """Save settings."""
        try:
            url = self.normalizeApiUrl(self.host_api.getText())
        except Exception as e:
            JOptionPane.showMessageDialog(
                None,
                "Invalid API URL: {}".format(e),
                "Error",
                JOptionPane.ERROR_MESSAGE)
            return

        token = self.api_token.getText()

        if re.match('^(?i)Bearer ', token):
            token = re.sub('^(?i)Bearer ', '', token)

        if not re.match(
            '([a-f\d]{8})-([a-f\d]{4})-([a-f\d]{4})-([a-f\d]{4})-([a-f\d]{12})',
                token
        ):
            JOptionPane.showMessageDialog(
                None,
                "Invalid TOKEN format!",
                "Error",
                JOptionPane.ERROR_MESSAGE)
            return

        save_setting = self._callbacks.saveExtensionSetting
        save_setting('host_api', url)
        save_setting('api_token', token)
        self.msgrel = True
        self.reload_config()
        return

    def reload_config(self):
        """Reload settings."""
        load_setting = self._callbacks.loadExtensionSetting
        host_api_url = load_setting('host_api') or ''
        host_api_token = load_setting('api_token') or ''
        # project_id = ''

        self.host_api.setText(host_api_url)
        self.api_token.setText(host_api_token)
        # self.project_id.setText(project_id)

        if self.msgrel:
            if self.host_api and self.api_token:
                JOptionPane.showMessageDialog(
                    None,
                    "API token and API url has been saved,\n \
                     Need to reload the extension",
                    "Informativo",
                    JOptionPane.INFORMATION_MESSAGE)

                print("[+] API token and API url been saved")
                print("[+] It´s necessary to reload the GAT Security Platform extension")
                return
            else:
                JOptionPane.showMessageDialog(
                    None,
                    "Unable to find GAT Core integration settings\n ",
                    "Informativo",
                    JOptionPane.INFORMATION_MESSAGE)

            print("[+] Configure Integration in Tab(GAT CORE Settings)")
            return

        try:
            vapi = self.checkAuth()

            if vapi.status_code == 200:
                data = json.loads(vapi.text)
                print("[ ] Connected: {}, {}".format(
                    data['name'], data['email'])
                )
                # if self.msgrel:
                JOptionPane.showMessageDialog(
                    None,
                    "Connected: {}, {}".format(
                        data['name'], data['email']),
                    "Informativo",
                    JOptionPane.INFORMATION_MESSAGE)

            else:
                raise Exception("Status_Code({})".format(vapi.status_code))

        except Exception as e:
            print("[-] GAT CORE Settings problem, can't connect to API.")
            print("[-] Exception: {}".format(e))

        return

    def getTabCaption(self):
        """Return the text to be displayed on the tab"""
        return "GAT CORE Settings"

    def getUiComponent(self):
        """Passes the UI to burp"""
        return self.gui_elements

    def getExportFilePath(self, file_id):
        """Return a CSV path under src/exports, independent of Burp's cwd."""
        ext_file = self._callbacks.getExtensionFilename()
        base_dir = os.path.dirname(os.path.abspath(ext_file)) if ext_file else os.getcwd()

        export_dir = os.path.join(base_dir, 'exports')
        if not os.path.isdir(export_dir):
            os.makedirs(export_dir)
        return os.path.join(export_dir, '{}.csv'.format(file_id))


    def generateReportGat(self, rows):
        quote = '"'
        Id = uuid.uuid4().hex
        self.fileId.append(Id)
        file_name = self.getExportFilePath(Id)

        with open(file_name, mode='w') as csv_file:
            fields = [
                'Tool_Type', 'IssueType', 'DetailsFinding_Title', 'Severity',
                'Web_Application_URI', 'Web_Application_Path', 'fTag', 'sTag',
                'Description', 'Recomenation_Title', 'Recommendation',
                'Request_Headers', 'Request_Payload', 'Response_Headers',
                'Response_Payload'
            ]
            writer = csv.DictWriter(
                csv_file,
                fieldnames=fields,
                quotechar=quote,
                quoting=csv.QUOTE_NONNUMERIC,
                lineterminator='\n'
            )
            writer.writeheader()
            writer.writerows(rows)
        csv_file.close()

        return Id

    def sendIssues(self):
        try:
            print("[+] GAT upload worker started.")
            # Consume the queue once so a second worker cannot replay the
            # same generated report IDs.
            if not self.uploadLock.acquire(False):
                print("[i] Upload worker already running; "
                      "repeated worker ignored.")
                return
            try:
                pendingIds = list(self.fileId)
                self.fileId = []
            finally:
                self.uploadLock.release()

            for Id in pendingIds:
                print("[+] Processing ID: {}".format(Id))
                file_name = self.getExportFilePath(Id)
                self.requestAPI(file_name)
        finally:
            self.isSending = False
            print("[+] GAT upload worker finished.")

    def launchThread(self, targetFunction, arguments=None, retur=False):   
        """Launches a thread against a specified target function"""
        if arguments:

            t = Thread(
                name='args', target=targetFunction, args=(arguments, )
            )
        else:
            t = Thread(
                name='no-args', target=targetFunction
            )

        t.setDaemon(True)
        t.start()

        if retur:
            r = t.join()
            return r
        return t

    def encodeContentForCsv(self, data):
        """Base64-encode content for a CSV cell, capped at 1 KB."""
        if data is None or len(data) == 0:
            return ""
        try:
            if len(data) > self.CSV_CONTENT_LIMIT:
                data = Arrays.copyOf(data, self.CSV_CONTENT_LIMIT)
            return "BASE64_DECODE:{}".format(
                Base64.getEncoder().encodeToString(data))
        except Exception as e:
            print("[-] Unable to encode content for CSV: {}".format(e))
            return ""

    def isAllowedPayloadMimeType(self, content_type):
        mime = (content_type or "").split(";")[0].strip().lower()
        if not mime:
            return False
        if mime in self.ALLOWED_PAYLOAD_MIME_TYPES:
            return True
        return mime.endswith("+json") or mime.endswith("+xml")

    def isAllowedTextPayload(self, content_type, data):
        if data is None or len(data) == 0:
            return False
        if not self.isAllowedPayloadMimeType(content_type):
            return False
        sample_len = min(len(data), self.CSV_CONTENT_LIMIT)
        binary_bytes = 0
        for index in range(sample_len):
            value = data[index] & 0xFF
            if value == 0:
                return False
            if value < 9 or (13 < value < 32):
                binary_bytes += 1
        return binary_bytes * 10 <= sample_len

    def getHeaderValue(self, headers, name):
        prefix = "{}:".format(name.lower())
        for header in headers:
            text = "{}".format(header)
            if text.lower().startswith(prefix):
                return text.split(":", 1)[1].strip()
        return ""

    def getPayloadForCsv(self, headers, body):
        content_type = self.getHeaderValue(headers, 'Content-Type')
        content_encoding = self.getHeaderValue(headers, 'Content-Encoding')
        if content_encoding and content_encoding.lower() != 'identity':
            return ""
        if not self.isAllowedTextPayload(content_type, body):
            return ""
        return self.encodeContentForCsv(body)

    def createContentColumns(self, issue):
        """Extract headers and small text payloads of the issue evidence."""
        columns = {
            'Request_Headers': '',
            'Request_Payload': '',
            'Response_Headers': '',
            'Response_Payload': ''
        }
        message = self.getIssueEvidenceMessage(issue)
        if message is None:
            return columns

        request = message.getRequest()
        if request is not None:
            request_info = self._helpers.analyzeRequest(request)
            request_headers = request_info.getHeaders()
            columns['Request_Headers'] = self.encodeContentForCsv(
                self._helpers.stringToBytes(
                    "\r\n".join(["{}".format(h) for h in request_headers])))
            body_offset = request_info.getBodyOffset()
            if body_offset < len(request):
                columns['Request_Payload'] = self.getPayloadForCsv(
                    request_headers,
                    Arrays.copyOfRange(request, body_offset, len(request)))

        response = message.getResponse()
        if response is not None:
            response_info = self._helpers.analyzeResponse(response)
            response_headers = response_info.getHeaders()
            columns['Response_Headers'] = self.encodeContentForCsv(
                self._helpers.stringToBytes(
                    "\r\n".join(["{}".format(h) for h in response_headers])))
            body_offset = response_info.getBodyOffset()
            if body_offset < len(response):
                columns['Response_Payload'] = self.getPayloadForCsv(
                    response_headers,
                    Arrays.copyOfRange(response, body_offset, len(response)))

        return columns

    def getRequestPath(self, message):
        """Return the path of the request stored in an evidence message."""
        path = ""
        try:
            request_url = message.getUrl()
            if request_url is not None:
                path = request_url.getPath() or ""
        except Exception:
            path = ""
        if not path:
            try:
                request_url = self._helpers.analyzeRequest(
                    message.getRequest()).getUrl()
                if request_url is not None:
                    path = request_url.getPath() or ""
            except Exception:
                path = ""
        return path

    def getMessageTarget(self, message):
        """Return (protocol, host, port) of the URL of an HTTP message."""
        try:
            url = message.getUrl()
        except Exception:
            url = None
        if url is not None:
            protocol = url.getProtocol()
            port = url.getPort()
            if port == -1:
                port = url.getDefaultPort()
            return protocol, url.getHost(), port
        service = message.getHttpService()
        if service is None:
            return None
        return (
            service.getProtocol(),
            service.getHost(),
            service.getPort(),
        )

    def targetsMatch(self, left, right):
        if left is None or right is None:
            return False
        if left[0] is None or left[1] is None:
            return False
        if right[0] is None or right[1] is None:
            return False
        return (left[0].lower() == right[0].lower()
                and left[1].lower() == right[1].lower()
                and left[2] == right[2])

    def getIssueEvidenceMessage(self, issue):
        """Return the evidence message Burp actually sent for the issue.

        Only messages sent to the issue's own host are considered; evidence
        collected while Burp followed a redirect to another host is ignored.
        Burp can alter the URI path while testing (for example when injecting
        into path segments), so issue.getUrl() keeps the original path. Prefer
        the evidence request whose path differs from it; otherwise use the
        first message that has a request on the issue's host.
        """
        messages = issue.getHttpMessages()
        if not messages:
            return None
        issue_target = self.getIssueTarget(issue)
        issue_url = issue.getUrl()
        issue_path = ""
        if issue_url is not None:
            issue_path = issue_url.getPath() or ""
        fallback = None
        ignored_targets = []
        for message in messages:
            if message.getRequest() is None:
                continue
            message_target = self.getMessageTarget(message)
            if (issue_target is not None and message_target is not None
                    and not self.targetsMatch(issue_target, message_target)):
                ignored_targets.append("{}://{}:{}".format(
                    message_target[0], message_target[1], message_target[2]))
                continue
            if fallback is None:
                fallback = message
            path = self.getRequestPath(message)
            if path and path != issue_path:
                if ignored_targets:
                    print(
                        "[+] Ignored evidence from other host(s) for issue "
                        "on {}://{}:{}: {}".format(
                            issue_target[0], issue_target[1], issue_target[2],
                            ", ".join(ignored_targets)))
                return message
        if ignored_targets:
            print(
                "[+] Ignored evidence from other host(s) for issue on "
                "{}://{}:{}: {}".format(
                    issue_target[0], issue_target[1], issue_target[2],
                    ", ".join(ignored_targets)))
        return fallback

    def getIssueRequestPath(self, issue):
        """Return the request path Burp actually sent for the issue."""
        message = self.getIssueEvidenceMessage(issue)
        if message is not None:
            path = self.getRequestPath(message)
            if path:
                return path
        issue_url = issue.getUrl()
        if issue_url is not None:
            return issue_url.getPath() or ""
        return ""

    def getIssueTarget(self, issue):
        """Return (protocol, host, port) of the URL where the issue was found.

        IScanIssue.getUrl() is authoritative. For issues found while Burp
        followed a redirect, getHttpService() can still point at the service
        of the request that triggered the redirect, so it must not be used
        to decide which host an issue belongs to.
        """
        issue_url = issue.getUrl()
        if issue_url is not None:
            protocol = issue_url.getProtocol()
            port = issue_url.getPort()
            if port == -1:
                port = issue_url.getDefaultPort()
            return protocol, issue_url.getHost(), port

        issue_service = issue.getHttpService()
        if issue_service is None:
            return None
        return (
            issue_service.getProtocol(),
            issue_service.getHost(),
            issue_service.getPort(),
        )

    def issueMatchesService(self, issue, service):
        service_target = (
            service.getProtocol(), service.getHost(), service.getPort())
        issue_target = self.getIssueTarget(issue)
        if not self.targetsMatch(issue_target, service_target):
            return False
        messages = issue.getHttpMessages()
        if messages:
            evidence_targets = []
            for message in messages:
                message_target = self.getMessageTarget(message)
                if message_target is not None:
                    evidence_targets.append(message_target)
            if evidence_targets and not any(
                    self.targetsMatch(t, service_target)
                    for t in evidence_targets):
                return False
        return True

    def getIssuesForService(self, service):
        """Return scan issues located on exactly this protocol/host/port.

        Burp's getScanIssues() matches issues by URL prefix, so a prefix like
        "https://example.com" also returns issues for other targets such as
        "https://example.com.other", the same host on a different port, or
        requests that only reference the host (for example as a redirect_uri
        parameter). Each issue is therefore matched against its own URL host
        and against the hosts of its evidence HTTP messages.
        """
        protocol = service.getProtocol()
        host = service.getHost()
        port = service.getPort()

        issues = self._callbacks.getScanIssues(
            "{}://{}".format(protocol, host)
        )
        if not issues:
            return []

        matched = []
        excluded_hosts = set()
        for issue in issues:
            if self.issueMatchesService(issue, service):
                matched.append(issue)
            else:
                issue_target = self.getIssueTarget(issue)
                if issue_target is not None:
                    excluded_hosts.add("{}://{}:{}".format(
                        issue_target[0], issue_target[1], issue_target[2]))

        excluded = len(issues) - len(matched)
        if excluded:
            print(
                "[+] Ignored {} issue(s) located on other hosts returned "
                "by Burp for {}://{}: {}.".format(
                    excluded, protocol, host,
                    ", ".join(sorted(excluded_hosts))))
        return matched

    def countHostIssues(self, requestResponses):
        count = 0
        icount = 0
        for reqResp in requestResponses:
            service = reqResp.getHttpService()
            requestIssues = self.getIssuesForService(service)

            if requestIssues:
                if len(requestIssues) > 0:
                    count += 1
                    icount += len(requestIssues)

        return count, icount

    def normalizeApiUrl(self, api_uri):
        """Normalize the configured GAT API URL while retaining its scheme and port."""
        api_uri = (api_uri or '').strip()
        if not api_uri:
            raise ValueError("API URL is required")

        if not re.match('^https?://', api_uri, re.I):
            if re.match('^(localhost|127\\.0\\.0\\.1)(:[0-9]+)?(/|$)', api_uri, re.I):
                api_uri = "http://{}".format(api_uri)
            else:
                api_uri = "https://{}".format(api_uri)

        parsed_url = URL(api_uri)
        if parsed_url.getProtocol().lower() not in ['http', 'https']:
            raise ValueError("Only HTTP and HTTPS URLs are supported")
        if not parsed_url.getHost():
            raise ValueError("API URL must include a host")

        return api_uri.rstrip('/')

    def resolveApiConnection(self, api_uri):
        """Resolve URL, port, TLS, host header, and base path for a GAT request."""
        normalized_url = self.normalizeApiUrl(api_uri)
        configured_url = URL(normalized_url)
        host = configured_url.getHost()
        is_local = host.lower() in ['localhost', '127.0.0.1']

        if is_local:
            protocol = configured_url.getProtocol().lower()
            port = configured_url.getPort()
            if port == -1:
                port = configured_url.getDefaultPort()
            use_https = protocol == 'https'
        else:
            # Preserve the existing remote behavior: HTTPS on port 443.
            protocol = 'https'
            port = 443
            use_https = True

        if port <= 0:
            raise ValueError("API URL has an invalid port")

        default_port = 443 if protocol == 'https' else 80
        host_header = host
        if port != default_port:
            host_header = "{}:{}".format(host, port)

        base_path = configured_url.getPath() or ''
        if base_path == '/':
            base_path = ''
        else:
            base_path = base_path.rstrip('/')

        return protocol, host, port, use_https, host_header, base_path, is_local

    def buildApiRequestUrl(self, connection, resource):
        """Build the target URL and request path from a resolved connection."""
        protocol, host, port, use_https, host_header, base_path, is_local = connection
        request_path = "{}{}".format(base_path, resource)
        api_url = URL(protocol, host, port, request_path)
        return api_url, request_path, host_header, port, use_https, is_local

    def requestAPI(self, filename):
        report_id = os.path.splitext(os.path.basename(filename))[0]
        if not self.uploadLock.acquire(False):
            print("[i] Report ID already being sent; duplicate upload "
                  "ignored for report ID: {}".format(report_id))
            return
        try:
            if report_id in self.submittedFileIds:
                print("[i] Report ID already queued; duplicate upload "
                      "ignored for report ID: {}".format(report_id))
                return
            self.submittedFileIds.add(report_id)
        finally:
            self.uploadLock.release()

        print("[+] Sending report ID to GAT: {}".format(report_id))
        load_setting = self._callbacks.loadExtensionSetting
        api_uri = load_setting('host_api') or ''
        api_token = load_setting('api_token') or ''
        projectid = self.projectId

        name_csv = os.path.basename(filename)
        try:
            connection = self.resolveApiConnection(api_uri)
            is_local = connection[6]

            if is_local:
                resource = "/vulnerability/upload/api/Burp"
            else:
                resource = "/app/vulnerability/upload/api/Burp"

            if projectid:
                resource = "{}/{}".format(resource, projectid)

            # The user can send only selected findings. Do not let findings
            # omitted from this CSV be treated as fixed by the GAT scan.
            resource = "{}?ignoreIssuesNotPresentInFile=true".format(resource)

            api_url, request_path, host_header, port, use_https, is_local = \
                self.buildApiRequestUrl(connection, resource)
        except Exception as e:
            print("[-] Invalid GAT API URL: {}".format(e))
            return

        try:
            dataList = []
            boundary = "----Boundary{}".format(name_csv.replace(".csv", ""))

            # 1. Monta o corpo primeiro para calcular o tamanho exato
            dataList.append('--' + boundary)
            dataList.append(
                'Content-Disposition: form-data; name="file"; filename="{}"'.format(
                    name_csv)
            )
            dataList.append('Content-Type: text/csv')
            dataList.append('')

            with open(filename, 'rb') as f:
                dataList.append(f.read())

            dataList.append('--' + boundary + '--')
            dataList.append('')
            body = '\r\n'.join(dataList)

            # CORREÇÃO: Converte string para bytes (e não bytesToString)
            newBody = self._helpers.stringToBytes(body)

            # 2. Monta os headers completos para evitar bloqueio da Cloudflare (403)
            protocol = "https" if use_https else "http"
            headers = ArrayList()
            headers.add('POST %s HTTP/1.1' % request_path)
            headers.add('Host: %s' % host_header)
            headers.add('User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36')
            headers.add('Accept: application/json, text/plain, */*')
            headers.add('Accept-Language: pt-BR,pt;q=0.9,en-US;q=0.8,en;q=0.7')
            headers.add('Authorization: Bearer %s' % api_token)
            headers.add('Origin: %s://%s' % (protocol, host_header))
            headers.add('Referer: %s://%s/' % (protocol, host_header))
            headers.add(
                'Content-Type: multipart/form-data; boundary={}'.format(
                    boundary)
            )
            headers.add('Content-Length: %d' % len(newBody))
            headers.add('Connection: close')

            newRequest = self._helpers.buildHttpMessage(headers, newBody)

            response = self._callbacks.makeHttpRequest(
                api_url.getHost(), port, use_https, newRequest)
            if response is None:
                raise Exception("No response received from GAT API")

            response_info = self._helpers.analyzeResponse(response)

            response_value = self._helpers.bytesToString(
                response)[response_info.getBodyOffset():].encode("utf-8")

        except Exception as e:
            print("[-] Issues failed file or sending ID:{} - Error: {}".format(
                name_csv, e)
            )
            return

        status_code = response_info.getStatusCode()
        if status_code == 200 or status_code == 201:
            self.removeCSV(filename)
            print("[+] Success ID: {}".format(name_csv.replace(".csv", "")))

        else:
            msg_erro = "Code: {}\nHeaders: {}\nBody: {}".format(
                status_code,
                response_info.getHeaders(),
                response_value[:500] if response_value else "Vazio"
            )
            print("[-] Failed sending Issues ID: {} - {}".format(
                name_csv.replace(".csv", ""), msg_erro))

            self.showMessageAsync(
                msg_erro,
                "Failed to send Issues",
                JOptionPane.ERROR_MESSAGE)
            self.removeCSV(filename)

    def showMessageAsync(self, message, title, message_type):
        """Show a dialog on the EDT so a worker thread never blocks on it."""
        try:
            SwingUtilities.invokeLater(
                lambda: JOptionPane.showMessageDialog(
                    None, message, title, message_type))
        except Exception as e:
            print("[-] Unable to show dialog: {}".format(e))

    def checkAuth(self):
        """
        Validar api + token GAT
        """
        load_setting = self._callbacks.loadExtensionSetting
        api_uri = load_setting('host_api') or ''
        api_token = load_setting('api_token') or ''

        resource = "/api/v1/me"
        connection = self.resolveApiConnection(api_uri)
        api_url, request_path, host_header, port, use_https, is_local = \
            self.buildApiRequestUrl(connection, resource)

        headers = ArrayList()
        headers.add('GET %s HTTP/1.1' % request_path)
        headers.add('Host: %s' % host_header)
        headers.add('Authorization: Bearer %s' % api_token)
        headers.add('Content-Type: application/json')

        newRequest = self._helpers.buildHttpMessage(headers, None)

        requestInfo = self._helpers.analyzeRequest(newRequest)
        headers = requestInfo.getHeaders()

        response = self._callbacks.makeHttpRequest(
            api_url.getHost(), port, use_https, newRequest)

        response_info = self._helpers.analyzeResponse(response)
        response_value = self._helpers.bytesToString(
            response)[response_info.getBodyOffset():].encode("utf-8")

        response = {}
        response['status_code'] = response_info.getStatusCode()
        response['text'] = response_value
        r = DotDict(response)
        return r

    def removeCSV(self, path):
        """ param <path> could either be relative or absolute. """
        if os.path.isfile(path) or os.path.islink(path):
            os.remove(path)
        else:
            raise ValueError("file {} is not a file".format(path))

    def clsProjectId(self, _):
        self.project_id.setText("")
        self.projectChoiceMade = False
        self.projectId = None
        JOptionPane.showMessageDialog(
            None,
            "Redefinido sem Projeto",
            "Informativo",
            JOptionPane.INFORMATION_MESSAGE)


class DotDict(dict):
    """dot.notation access to dictionary attributes"""

    def __getattr__(self, attr):
        return self.get(attr)
    __setattr__ = dict.__setitem__
    __delattr__ = dict.__delitem__

    def __getstate__(self):
        return self

    def __setstate__(self, state):
        self.update(state)
        self.__dict__ = self
