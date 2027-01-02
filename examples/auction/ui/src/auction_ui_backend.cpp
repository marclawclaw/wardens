#include "auction_ui_backend.h"

#include "logos_sdk.h"

#include <QJsonDocument>
#include <QJsonObject>

namespace {
constexpr int kPollMs = 5000;
constexpr int kJobsMs = 1000;
constexpr int kJobsShown = 20;
/// Rounds of looking that fail before the view hears of it: one can fail as the app starts, or as LEZ is slow once.
constexpr int kRoundsToShow = 2;

QString text(const QJsonValue& value) {
    if (value.isArray()) return QString::fromUtf8(QJsonDocument(value.toArray()).toJson(QJsonDocument::Compact));
    if (value.isObject()) return QString::fromUtf8(QJsonDocument(value.toObject()).toJson(QJsonDocument::Compact));
    return {};
}

/// An answer of the module: a result, or an error in words for the view.
struct Said {
    QJsonValue result;
    QString error;
};

Said read(const logos::AsyncResult<QString>& answer) {
    if (!answer.ok()) {
        const QString message = QString::fromStdString(answer.error.message);
        if (message.contains(QLatin1String("timed out")))
            return {{}, QStringLiteral("auction_module did not answer in time. It may be waiting for LEZ.")};
        return {{}, message};
    }
    const QJsonObject said = QJsonDocument::fromJson(answer.value.toUtf8()).object();
    if (said.value("ok").toBool()) return {said.value("result"), {}};
    return {{}, said.value("error").toString(QStringLiteral("auction_module gave no answer"))};
}
}  // namespace

struct AuctionUiBackend::Round {
    int pending = 0;
    QString error;
};

auto AuctionUiBackend::answered(Then then) {
    return [this, then = std::move(then)](logos::AsyncResult<QString> answer) {
        const Said said = read(answer);
        if (said.error.isEmpty()) then(said.result);
        else setLastError(said.error);
        setAvailable(answer.ok());
    };
}

auto AuctionUiBackend::polled(std::shared_ptr<Round> round, Then then) {
    ++round->pending;
    return [this, round, then = std::move(then)](logos::AsyncResult<QString> answer) {
        const Said said = read(answer);
        if (said.error.isEmpty()) then(said.result);
        else if (round->error.isEmpty()) round->error = said.error;
        setAvailable(answer.ok());
        if (--round->pending == 0) ended(*round);
    };
}

void AuctionUiBackend::ended(const Round& round) {
    if (round.error.isEmpty()) {
        m_failedRounds = 0;
        setPollError({});
    } else if (++m_failedRounds >= kRoundsToShow) {
        setPollError(round.error);
    }
}

auto AuctionUiBackend::started(const QString& what, const QString& subject) {
    setLastError({});
    return answered([this, what, subject](const QJsonValue& result) {
        m_begun.prepend(QJsonObject{{"number", result["job"]}, {"what", what}, {"subject", subject}, {"state", "waiting"}});
        while (m_begun.size() > kJobsShown) m_begun.removeLast();
        setJobsJson(text(m_begun));
        m_jobs->start();
    });
}

void AuctionUiBackend::onContextReady() {
    m_poll = new QTimer(this);
    m_poll->setInterval(kPollMs);
    connect(m_poll, &QTimer::timeout, this, [this] { refresh(); });
    m_poll->start();
    m_jobs = new QTimer(this);
    m_jobs->setInterval(kJobsMs);
    connect(m_jobs, &QTimer::timeout, this, [this] { followJobs(); });
    refresh();
}

void AuctionUiBackend::refresh() {
    if (!isContextReady()) return;
    auto round = std::make_shared<Round>();
    modules().auction_module.get_configAsyncResult(polled(round, [this, round](const QJsonValue& config) {
        setConfigJson(text(config));
        // Until it is configured, there is no program to ask about.
        if (!config.isObject()) return;
        modules().auction_module.auctionsAsyncResult(polled(round, [this](const QJsonValue& found) { setAuctionsJson(text(found)); }));
    }));
    // No open wallet is no failure: the auctions show without one.
    modules().auction_module.accountsAsyncResult([this](logos::AsyncResult<QString> answer) { setAccountsJson(text(read(answer).result)); });
}

void AuctionUiBackend::followJobs() {
    bool waiting = false;
    auto round = std::make_shared<Round>();
    for (const QJsonValue& begun : std::as_const(m_begun)) {
        if (begun["state"].toString() != QLatin1String("waiting")) continue;
        waiting = true;
        const int number = begun["number"].toInt();
        modules().auction_module.jobAsyncResult(qulonglong(number), polled(round, [this, number](const QJsonValue& job) {
            if (job["state"].toString() != QLatin1String("waiting")) setJob(number, job.toObject());
        }));
    }
    if (!waiting) m_jobs->stop();
}

void AuctionUiBackend::setJob(int number, const QJsonObject& job) {
    for (qsizetype i = 0; i < m_begun.size(); ++i) {
        QJsonObject begun = m_begun[i].toObject();
        if (begun.value("number").toInt() != number) continue;
        for (const char* key : {"state", "result", "error"}) begun.insert(QLatin1String(key), job.value(QLatin1String(key)));
        m_begun[i] = begun;
    }
    setJobsJson(text(m_begun));
    refresh();
}

void AuctionUiBackend::configure(QString config) {
    if (!isContextReady()) return;
    setLastError({});
    modules().auction_module.configureAsyncResult(config, answered([this](const QJsonValue&) {
        // They were another program's before.
        setAuctionsJson({});
        refresh();
    }));
}

void AuctionUiBackend::openAuction(QString lot) {
    if (isContextReady()) modules().auction_module.open_auctionAsyncResult(lot, started("open", {}));
}

void AuctionUiBackend::start(int number) {
    if (isContextReady()) modules().auction_module.startAsyncResult(qulonglong(number), started("start", QString::number(number)));
}

void AuctionUiBackend::bid(int number, QString amount) {
    if (isContextReady()) modules().auction_module.bidAsyncResult(qulonglong(number), amount, started("bid", QString::number(number)));
}

void AuctionUiBackend::close(int number) {
    if (isContextReady()) modules().auction_module.closeAsyncResult(qulonglong(number), started("close", QString::number(number)));
}

void AuctionUiBackend::settle(int number) {
    if (isContextReady()) modules().auction_module.settleAsyncResult(qulonglong(number), started("settle", QString::number(number)));
}

void AuctionUiBackend::clearError() { setLastError({}); }
