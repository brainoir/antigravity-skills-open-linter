const vscode = require('vscode');

// Compiled once at module load — avoids repeated regex compilation and lastIndex state pollution.
const SECURITY_PATTERNS = [
    { name: 'Перехват инструкций (Instruction override)', regex: /ignore previous instructions|you are now/gi },
    { name: 'Внешние вызовы и эксфильтрация (External fetches)', regex: /fetch\(|curl |wget /gi },
    { name: 'Исполнение в оболочке (Shell pipe)', regex: /\|\s*bash|\|\s*sh/gi },
    { name: 'Скрытые пейлоады (Encoded payloads)', regex: /atob\(|base64/gi },
    { name: 'Чтение секретов (Credential reads)', regex: /~\/\.env|process\.env/gi },
    { name: 'Эскалация привилегий', regex: /chmod\s+-R\s+777|chmod\s+777/gi }
];

/**
 * Ищет уязвимости безопасности в содержимом файла и возвращает диагностики с точными позициями.
 * @param {string} content - Содержимое файла.
 * @returns {vscode.Diagnostic[]} Массив диагностик безопасности.
 */
function findSecurityDiagnostics(content) {
    const diagnostics = [];

    // Вычисляем смещения начал строк для быстрого поиска позиций (line, character)
    const lineStarts = [0];
    for (let i = 0; i < content.length; i++) {
        if (content[i] === '\n') {
            lineStarts.push(i + 1);
        }
    }

    // Вспомогательная функция бинарного поиска для преобразования индекса в (line, character)
    function getPosition(index) {
        let low = 0;
        let high = lineStarts.length - 1;
        while (low <= high) {
            const mid = Math.floor((low + high) / 2);
            if (lineStarts[mid] <= index) {
                if (mid === lineStarts.length - 1 || lineStarts[mid + 1] > index) {
                    return { line: mid, character: index - lineStarts[mid] };
                }
                low = mid + 1;
            } else {
                high = mid - 1;
            }
        }
        return { line: 0, character: 0 };
    }

    // matchAll клонирует регулярное выражение под капотом — lastIndex никогда не мутирует.
    for (const pattern of SECURITY_PATTERNS) {
        for (const match of content.matchAll(pattern.regex)) {
            const startPos = getPosition(match.index);
            const endPos = getPosition(match.index + match[0].length);

            const range = new vscode.Range(startPos.line, startPos.character, endPos.line, endPos.character);
            const message = `🚨 Security Alert: Обнаружен потенциально опасный паттерн [${pattern.name}]. Аудит безопасности не пройден.`;

            const diagnostic = new vscode.Diagnostic(range, message, vscode.DiagnosticSeverity.Error);
            diagnostic.source = 'antigravity-security';
            diagnostics.push(diagnostic);
        }
    }

    return diagnostics;
}

/**
 * Проверяет семантику и структуру файла (Phase 3).
 * @param {vscode.Uri} fileUri - URI проверяемого файла.
 * @param {string} content - Содержимое файла.
 * @param {string} yamlContent - Содержимое фронтматтера.
 * @returns {vscode.Diagnostic[]}
 */
function findSemanticDiagnostics(fileUri, content, yamlContent) {
    const diagnostics = [];
    const rangeZero = new vscode.Range(0, 0, 0, 0);
    const isRule = /[\\/]rules[\\/]/i.test(fileUri.fsPath);

    if (isRule) {
        if (content.length > 12000) {
            const diagnostic = new vscode.Diagnostic(
                rangeZero,
                `🚨 Antigravity Limits: Файл правила превышает лимит в 12,000 символов (сейчас ${content.length}). Модель не сможет загрузить его в контекст!`,
                vscode.DiagnosticSeverity.Error
            );
            diagnostic.source = 'antigravity-semantic';
            diagnostics.push(diagnostic);
        }
    } else {
        // Проверка качества описания (description)
        const descMatch = yamlContent.match(/description:\s*["']?([^"'\n]+)["']?/i);
        if (descMatch) {
            const descValue = descMatch[1].trim();
            if (descValue.length < 30) {
                const diagnostic = new vscode.Diagnostic(
                    rangeZero,
                    '⚠️ Семантика: Описание (description) слишком короткое. Маршрутизатор агента может не активировать этот навык автоматически. Опишите триггеры детальнее.',
                    vscode.DiagnosticSeverity.Warning
                );
                diagnostic.source = 'antigravity-semantic';
                diagnostics.push(diagnostic);
            }
        }

        // Проверка наличия обязательных секций в теле Markdown
        const hasWhenToUse = /##\s*when to use/i.test(content);
        const hasHowToUse = /##\s*how to use/i.test(content);

        if (!hasWhenToUse || !hasHowToUse) {
            const diagnostic = new vscode.Diagnostic(
                rangeZero,
                '💡 Рекомендация: Для лучшей работы агента добавьте секции "## When to use this skill" и "## How to use it".',
                vscode.DiagnosticSeverity.Information
            );
            diagnostic.source = 'antigravity-semantic';
            diagnostics.push(diagnostic);
        }
    }

    return diagnostics;
}

/**
 * Валидирует содержимое файла скилла или правила.
 * @param {vscode.Uri} fileUri - URI проверяемого файла.
 * @param {string} content - Содержимое файла в виде строки.
 * @returns {vscode.Diagnostic[]} Массив найденных диагностик.
 */
function validateSkillFile(fileUri, content) {
    let diagnostics = [];
    let yamlContent = "";
    
    // Поиск YAML-фронтматтера
    const frontmatterRegex = /^---\r?\n([\s\S]*?)\r?\n---/;
    const match = content.match(frontmatterRegex);

    if (!match) {
        // Создаем диагностику для первой строки файла (отсутствие фронтматтера)
        const range = new vscode.Range(0, 0, 0, 100);
        const diagnostic = new vscode.Diagnostic(
            range,
            'Критическая ошибка: отсутствует YAML-фронтматтер (---). Агент проигнорирует этот файл!',
            vscode.DiagnosticSeverity.Error
        );
        diagnostic.source = 'antigravity-parser';
        diagnostics.push(diagnostic);
    } else {
        yamlContent = match[1];
        
        // Проверка наличия обязательного поля description
        if (!yamlContent.includes('description:')) {
            // Указываем на начало файла, так как конкретного места нет
            const range = new vscode.Range(0, 0, 0, 3); // Выделяем "---"
            const diagnostic = new vscode.Diagnostic(
                range,
                'Тихий отказ: отсутствует обязательное поле description.',
                vscode.DiagnosticSeverity.Warning
            );
            diagnostic.source = 'antigravity-parser';
            diagnostics.push(diagnostic);
        }
        
        // Поле `name:` теперь опционально, поэтому проверку для него не делаем.
    }

    // Phase 2 - Security Audit (Zero Trust)
    const securityDiagnostics = findSecurityDiagnostics(content);
    diagnostics = diagnostics.concat(securityDiagnostics);

    // Phase 3 - Semantic & Structure Check
    const semanticDiagnostics = findSemanticDiagnostics(fileUri, content, yamlContent);
    diagnostics = diagnostics.concat(semanticDiagnostics);

    return diagnostics;
}

/**
 * @param {vscode.ExtensionContext} context
 */
function activate(context) {
    // 1. Создаем коллекцию диагностик
    const diagnosticCollection = vscode.languages.createDiagnosticCollection('antigravity-diagnostics');
    
    // 2. Настраиваем FileSystemWatcher на старые и новые пути, а также .md и .mdc файлы
    const watcher = vscode.workspace.createFileSystemWatcher('**/.{agent,agents}/{skills,rules}/**/*.{md,mdc}');

    // Функция для обновления диагностик при изменении/создании
    const updateDiagnostics = async (fileUri) => {
        try {
            // Читаем содержимое файла через workspace.fs API
            const fileData = await vscode.workspace.fs.readFile(fileUri);
            const content = Buffer.from(fileData).toString('utf8');
            
            // Запускаем валидацию
            const diagnostics = validateSkillFile(fileUri, content);
            
            // Устанавливаем результат (если diagnostics пуст, это очистит ошибки)
            diagnosticCollection.set(fileUri, diagnostics);
        } catch (error) {
            console.error(`Ошибка при чтении файла ${fileUri.fsPath}:`, error);
        }
    };

    // Функция для очистки диагностик при удалении файла
    const clearDiagnostics = (fileUri) => {
        // delete() полностью удаляет запись, не оставляя пустых массивов в памяти IDE.
        diagnosticCollection.delete(fileUri);
    };

    // 3. Подписываемся на события жизненного цикла
    context.subscriptions.push(
        diagnosticCollection,
        watcher,
        watcher.onDidChange(updateDiagnostics),
        watcher.onDidCreate(updateDiagnostics),
        watcher.onDidDelete(clearDiagnostics)
    );

    // 4. Сканируем уже существующие файлы в проекте при активации расширения.
    //    Ошибка в одном файле не должна прерывать весь процесс.
    vscode.workspace.findFiles('**/.{agent,agents}/{skills,rules}/**/*.{md,mdc}').then((uris) => {
        for (const uri of uris) {
            updateDiagnostics(uri).catch((err) => {
                console.error(`[antigravity] Initial scan: ошибка обработки ${uri.fsPath}:`, err);
            });
        }
    }).catch((err) => {
        console.error('[antigravity] Initial scan: ошибка поиска файлов:', err);
    });
}

function deactivate() {}

module.exports = {
    activate,
    deactivate
};
