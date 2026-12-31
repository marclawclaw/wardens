#include "sealed_letter_ui_backend.h"

#include "logos_sdk.h"

#include <sodium.h>

#include <QFile>
#include <QJsonDocument>
#include <QJsonObject>
#include <QTemporaryDir>

#include <algorithm>

namespace {
constexpr int kPollMs = 5000;
constexpr int kJobsMs = 1000;
constexpr int kJobsShown = 20;
constexpr int kRequestsRead = 50;
/// Rounds of looking that fail before the view hears of it: one can fail as the app starts, or as LEZ is slow once.
constexpr int kRoundsToShow = 2;
/// What a letter's key is said to be worth, in what LEZ counts. Cohorts take a request only if their bonds cover it.
constexpr auto kValue = "1000";
/// How a request for a letter's key is told from others: its context starts with "sealed-letter", in 16 bytes.
const QByteArray kTag = QByteArray("sealed-letter").leftJustified(16, '\0');

QString text(const QJsonValue& value) {
    if (value.isArray()) return QString::fromUtf8(QJsonDocument(value.toArray()).toJson(QJsonDocument::Compact));
    if (value.isObject()) return QString::fromUtf8(QJsonDocument(value.toObject()).toJson(QJsonDocument::Compact));
    return {};
}

QString hex(const envelope::Bytes32& bytes) {
    return QString::fromLatin1(QByteArray(reinterpret_cast<const char*>(bytes.data()), qsizetype(bytes.size())).toHex());
}

std::optional<envelope::Bytes32> bytes32(const QByteArray& given) {
    envelope::Bytes32 bytes;
    if (given.size() != qsizetype(bytes.size())) return {};
    std::copy(given.begin(), given.end(), bytes.begin());
    return bytes;
}

/// The failure of a call, in words for the view.
QString failure(const std::string& message) {
    const QString said = QString::fromStdString(message);
    if (said.contains(QLatin1String("timed out")))
        return QStringLiteral("wardens_module did not answer in time. It may be waiting for LEZ.");
    return said;
}
}  // namespace

struct SealedLetterUiBackend::Round {
    int pending = 0;
    QString error;
};

template <typename Answer>
auto SealedLetterUiBackend::answered(Then then) {
    return [this, then = std::move(then)](logos::AsyncResult<Answer> answer) {
        setAvailable(answer.ok());
        if (!answer.ok()) {
            setLastError(failure(answer.error.message));
            return;
        }
        const QJsonObject said = QJsonDocument::fromJson(answer.value.toUtf8()).object();
        if (said.value("ok").toBool()) then(said.value("result"));
        else setLastError(said.value("error").toString(QStringLiteral("wardens_module gave no answer")));
    };
}

template <typename Answer>
auto SealedLetterUiBackend::polled(std::shared_ptr<Round> round, Then then) {
    ++round->pending;
    return [this, round, then = std::move(then)](logos::AsyncResult<Answer> answer) {
        setAvailable(answer.ok());
        QString error;
        if (!answer.ok()) {
            error = failure(answer.error.message);
        } else {
            const QJsonObject said = QJsonDocument::fromJson(answer.value.toUtf8()).object();
            if (said.value("ok").toBool()) then(said.value("result"));
            else error = said.value("error").toString(QStringLiteral("wardens_module gave no answer"));
        }
        if (round->error.isEmpty()) round->error = error;
        if (--round->pending == 0) ended(*round);
    };
}

void SealedLetterUiBackend::ended(const Round& round) {
    if (round.error.isEmpty()) {
        m_failedRounds = 0;
        setPollError({});
    } else if (++m_failedRounds >= kRoundsToShow) {
        setPollError(round.error);
    }
}

auto SealedLetterUiBackend::started(const QString& what, const QString& subject, Finish finish) {
    setLastError({});
    return answered<QString>([this, what, subject, finish = std::move(finish)](const QJsonValue& result) {
        if (finish) m_finish[result["job"].toInt()] = finish;
        m_begun.prepend(QJsonObject{{"number", result["job"]}, {"what", what}, {"subject", subject}, {"state", "waiting"}});
        while (m_begun.size() > kJobsShown) m_begun.removeLast();
        setJobsJson(text(m_begun));
        m_jobs->start();
    });
}

void SealedLetterUiBackend::onContextReady() {
    m_poll = new QTimer(this);
    m_poll->setInterval(kPollMs);
    connect(m_poll, &QTimer::timeout, this, [this] { refresh(); });
    m_poll->start();
    m_jobs = new QTimer(this);
    m_jobs->setInterval(kJobsMs);
    connect(m_jobs, &QTimer::timeout, this, [this] { followJobs(); });
    refresh();
}

void SealedLetterUiBackend::refresh() {
    if (!isContextReady()) return;
    auto round = std::make_shared<Round>();
    modules().wardens_module.get_configAsyncResult(polled<QString>(round, [this, round](const QJsonValue& config) {
        setConfigJson(text(config));
        // Until it is configured, there is no program to ask about.
        if (!config.isObject()) return;
        auto& module = modules().wardens_module;
        module.statusAsyncResult(polled<QString>(round, [this](const QJsonValue& status) { setStatusJson(text(status)); }));
        module.programAsyncResult(polled<QString>(round, [this](const QJsonValue& program) { setProgramJson(text(program)); }));
        module.requestsAsyncResult(0, kRequestsRead, polled<QString>(round, [this](const QJsonValue& found) {
            const QString tag = QString::fromLatin1(kTag.toHex());
            QJsonArray letters;
            for (const QJsonValue& request : found.toArray())
                if (request["secret"]["context"].toString().startsWith(tag)) letters.append(request);
            setLettersJson(text(letters));
        }));
        lookAtLetter(round);
    }));
}

void SealedLetterUiBackend::lookAtLetter(std::shared_ptr<Round> round) {
    const QString id = letterId();
    if (id.isEmpty()) return;
    modules().wardens_module.secretAsyncResult(id, polled<QString>(round, [this, id, round](const QJsonValue& secret) {
        if (id != letterId()) return;
        setLetterJson(text(secret));
        const QJsonValue last = secret["lastEvent"];
        if (!last.isDouble()) return;
        modules().wardens_module.eventAsyncResult(qulonglong(last.toInteger()), polled<QString>(round, [this, id](const QJsonValue& event) {
            if (id == letterId()) setEventJson(text(event));
        }));
    }));
}

void SealedLetterUiBackend::followJobs() {
    bool waiting = false;
    auto round = std::make_shared<Round>();
    for (const QJsonValue& begun : std::as_const(m_begun)) {
        if (begun["state"].toString() != QLatin1String("waiting")) continue;
        waiting = true;
        const int number = begun["number"].toInt();
        modules().wardens_module.jobAsyncResult(qulonglong(number), polled<QString>(round, [this, number](const QJsonValue& job) {
            if (job["state"].toString() != QLatin1String("waiting")) setJob(number, job.toObject());
        }));
    }
    if (!waiting) m_jobs->stop();
}

void SealedLetterUiBackend::setJob(int number, QJsonObject job) {
    // Two looks can find the same end: only the first finishes the job.
    if (const auto finish = m_finish.extract(number); finish && job["state"].toString() == QLatin1String("done")) {
        const QString error = finish.mapped()(job["result"]);
        if (!error.isEmpty()) job = {{"state", "failed"}, {"error", error}};
    }
    for (qsizetype i = 0; i < m_begun.size(); ++i) {
        QJsonObject begun = m_begun[i].toObject();
        if (begun.value("number").toInt() != number || begun.value("state").toString() != QLatin1String("waiting")) continue;
        for (const char* key : {"state", "result", "error"}) begun.insert(QLatin1String(key), job.value(QLatin1String(key)));
        m_begun[i] = begun;
    }
    setJobsJson(text(m_begun));
    refresh();
}

void SealedLetterUiBackend::askForKey(QString reader, QString keeper) {
    if (!isContextReady() || sodium_init() < 0) return;
    QByteArray context = kTag;
    context.resize(32);
    randombytes_buf(context.data() + kTag.size(), size_t(context.size() - kTag.size()));
    // The keeper raises the one event there can be, and the wardens encrypt their shares to the reader.
    const QJsonObject request{{"actions", QJsonArray{"release"}}, {"raiser", QJsonObject{{"account", keeper}}},
                              {"recipient", reader}, {"value", kValue}, {"context", QString::fromLatin1(context.toHex())}};
    modules().wardens_module.request_secretAsyncResult(text(request), started("askForKey", {}));
}

void SealedLetterUiBackend::seal(QString id, QString letter) {
    if (!isContextReady()) return;
    setLastError({});
    modules().wardens_module.secretAsyncResult(id, answered<QString>([this, id, letter](const QJsonValue& secret) {
        const auto secretId = bytes32(QByteArray::fromHex(id.toLatin1()));
        const auto key = bytes32(QByteArray::fromHex(secret["state"]["key"].toString().toLatin1()));
        const std::string sealed = secretId && key ? envelope::seal(*secretId, *key, letter.toStdString()) : std::string();
        if (sealed.empty()) setLastError(QStringLiteral("The wardens have not made this letter's key yet."));
        else setSealedJson(text(QJsonObject{{"id", id}, {"text", QString::fromStdString(sealed)}}));
    }));
}

void SealedLetterUiBackend::letOpen(QString id) {
    if (!isContextReady()) return;
    const QJsonObject event{{"secret", id}, {"action", "release"}};
    modules().wardens_module.raise_eventAsyncResult(text(event), started("letOpen", id));
}

void SealedLetterUiBackend::look(QString sealed) {
    m_sealed = envelope::parse(sealed.toStdString());
    setLetterText({});
    setLetterJson({});
    setEventJson({});
    setLetterId(m_sealed ? hex(m_sealed->secretId) : QString());
    if (m_sealed && isContextReady()) lookAtLetter(std::make_shared<Round>());
}

void SealedLetterUiBackend::read() {
    if (!isContextReady() || !m_sealed) return;
    // The module writes the secret to a file, in a directory that only this user can enter. It goes with `dir`.
    const auto dir = std::make_shared<QTemporaryDir>();
    if (!dir->isValid()) {
        setLastError(dir->errorString());
        return;
    }
    const QString path = dir->filePath("secret");
    const auto finish = [this, dir, path, sealed = *m_sealed](const QJsonValue& result) -> QString {
        if (!result["opened"].toBool()) {
            const qsizetype wrong = result["wrongSeats"].toArray().size();
            return wrong == 0 ? QStringLiteral("Too few wardens have given their shares yet. Try again soon.")
                              : QStringLiteral("%1 wardens gave wrong shares, and too few right ones are there.").arg(wrong);
        }
        QFile file(path);
        if (!file.open(QIODevice::ReadOnly)) return file.errorString();
        QByteArray read = file.readAll();
        file.remove();
        auto secret = bytes32(read);
        sodium_memzero(read.data(), size_t(read.size()));
        const auto letter = secret ? envelope::open(sealed, *secret) : std::nullopt;
        if (secret) sodium_memzero(secret->data(), secret->size());
        if (!letter) return QStringLiteral("The text was changed after it was sealed, so it does not open.");
        // Unless another was pasted in the meantime.
        if (letterId() == hex(sealed.secretId)) setLetterText(QString::fromStdString(*letter));
        return {};
    };
    modules().wardens_module.open_releaseAsyncResult(letterId(), QString(), path, started("read", letterId(), finish));
}

void SealedLetterUiBackend::clearError() { setLastError({}); }
